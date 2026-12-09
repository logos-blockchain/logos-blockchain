use std::{
    fmt::{Debug, Formatter},
    future::ready,
    net::{IpAddr, SocketAddr},
    time::Duration,
};

use futures::{StreamExt as _, stream::FuturesUnordered};
use lb_utils::bounded_duration::{MinimalBoundedDuration, NANO};
use sntpc::{NtpContext, NtpResult, StdTimestampGen, get_time};
use sntpc_net_tokio::UdpSocketWrapper;
use tokio::{
    net::{ToSocketAddrs, UdpSocket, lookup_host},
    time::sleep,
};

/// How far from their median the offsets that make up a majority may be. The
/// NTP pool penalizes servers its monitors find more than 100 ms off, and a
/// lookup returns servers near the host, so honest replies fall well within
/// it, while a server alone can shift the time by at most a tenth of a 1 s
/// slot.
const AGREEMENT: Duration = Duration::from_millis(100);

#[derive(thiserror::Error, Debug)]
pub enum Error {
    #[error(transparent)]
    Io(std::io::Error),
    #[error(
        "{replies} of the {addresses} NTP server addresses of the listening interface's IP \
         version replied, but not a majority within {:?} of their median",
        AGREEMENT
    )]
    NoMajority { replies: usize, addresses: usize },
}

#[serde_with::serde_as]
#[derive(Debug, Copy, Clone, serde::Serialize, serde::Deserialize)]
pub struct NTPClientSettings {
    /// How long a round of requests waits for the servers' replies
    #[serde_as(as = "MinimalBoundedDuration<1, NANO>")]
    pub timeout: Duration,
    pub listening_interface: IpAddr,
}

#[derive(Clone)]
pub struct AsyncNTPClient {
    settings: NTPClientSettings,
    ntp_context: NtpContext<StdTimestampGen>,
}

impl Debug for AsyncNTPClient {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AsyncNTPClient")
            .field("settings", &self.settings)
            .finish_non_exhaustive()
    }
}

impl AsyncNTPClient {
    #[must_use]
    pub fn new(settings: NTPClientSettings) -> Self {
        let ntp_context = NtpContext::new(StdTimestampGen::default());
        Self {
            settings,
            ntp_context,
        }
    }

    async fn get_time(&self, host: SocketAddr) -> sntpc::Result<NtpResult> {
        let socket = UdpSocket::bind(SocketAddr::new(self.settings.listening_interface, 0))
            .await
            .map_err(|_| sntpc::Error::Network)?; // same error that get_time returns for io
        get_time(host, &UdpSocketWrapper::new(socket), self.ntp_context).await
    }

    /// How far ahead of the system clock the time of the NTP servers at `pool`
    /// is: the median of the offsets they reply within the timeout, if a
    /// majority of them agree on it (see [`majority_offset`]).
    ///
    /// Only the addresses of the listening interface's IP version are asked,
    /// as the others are out of its reach.
    pub async fn request_offset<Addresses>(&self, pool: Addresses) -> Result<time::Duration, Error>
    where
        Addresses: ToSocketAddrs + Sync,
    {
        let is_ipv4 = self.settings.listening_interface.is_ipv4();
        let hosts: Vec<_> = lookup_host(&pool)
            .await
            .map_err(Error::Io)?
            .filter(|host| host.is_ipv4() == is_ipv4)
            .collect();
        let offsets: Vec<_> = hosts
            .iter()
            .map(|host| self.get_time(*host))
            .collect::<FuturesUnordered<_>>()
            .filter_map(|reply| ready(reply.ok().map(|reply| reply.offset())))
            .take_until(sleep(self.settings.timeout))
            .collect()
            .await;
        let replies = offsets.len();
        majority_offset(offsets, hosts.len())
            .map(time::Duration::microseconds)
            .ok_or(Error::NoMajority {
                replies,
                addresses: hosts.len(),
            })
    }
}

/// The median of `offsets`, if more than half of the `addresses` asked replied
/// within [`AGREEMENT`] of it. A server alone can then take the result at most
/// [`AGREEMENT`] away from the others' replies.
fn majority_offset(mut offsets: Vec<i64>, addresses: usize) -> Option<i64> {
    offsets.sort_unstable();
    let median = *offsets.get(offsets.len() / 2)?;
    let agreeing = offsets
        .iter()
        .filter(|offset| Duration::from_micros(offset.abs_diff(median)) <= AGREEMENT)
        .count();
    (agreeing > addresses / 2).then_some(median)
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    #[tokio::test]
    async fn real_ntp_request() -> Result<(), Error> {
        let ntp_server_ip = "pool.ntp.org";
        let ntp_server_address = format!("{ntp_server_ip}:123");

        let settings = NTPClientSettings {
            timeout: Duration::from_secs(3),
            listening_interface: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        };
        let client = AsyncNTPClient::new(settings);

        let _offset = client.request_offset(ntp_server_address).await?;

        Ok(())
    }

    /// A second, in microseconds.
    const SECOND: i64 = 1_000_000;

    #[test]
    fn one_server_cannot_set_the_time_alone() {
        // Two of three addresses reply, 40 s apart: neither reply has another
        // that agrees with it, so there is no majority to follow.
        assert_eq!(majority_offset(vec![0, 40 * SECOND], 3), None);
    }

    #[test]
    fn servers_far_from_the_majority_are_outvoted() {
        let far_ahead = 50 * 365 * 24 * 3_600 * SECOND;
        assert_eq!(
            majority_offset(vec![far_ahead, SECOND, SECOND, SECOND], 4),
            Some(SECOND)
        );
        assert_eq!(
            majority_offset(vec![-far_ahead, SECOND, SECOND, SECOND, far_ahead], 5),
            Some(SECOND)
        );
    }

    #[test]
    fn a_server_moves_the_time_by_the_agreement_at_most() {
        let agreement = i64::try_from(AGREEMENT.as_micros()).unwrap();
        assert_eq!(majority_offset(vec![0, agreement], 3), Some(agreement));
        assert_eq!(majority_offset(vec![0, agreement + 1], 3), None);
    }

    #[test]
    fn fewer_agreeing_replies_than_a_majority_give_no_offset() {
        assert_eq!(majority_offset(vec![SECOND, SECOND], 4), None);
        assert_eq!(majority_offset(vec![], 0), None);
    }
}

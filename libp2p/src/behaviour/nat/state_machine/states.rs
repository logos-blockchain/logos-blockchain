use std::fmt::Debug;

use libp2p::Multiaddr;

impl super::State<Uninitialized> {
    pub const fn new() -> Self {
        Self {
            state: Uninitialized(()),
        }
    }
}

/// Represents the initial state of the state machine. There is no known
/// external address at this point.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Uninitialized(
    // Intentionally private so that this state cannot be constructed outside this module
    (),
);

impl Uninitialized {
    #[expect(
        clippy::unused_self,
        reason = "The aim of the pattern is to consume self."
    )]
    pub const fn into_test_if_public(self, local_address: Multiaddr) -> TestIfPublic {
        TestIfPublic { local_address }
    }

    /// With no listen address that the default gateway can map, the confirmed
    /// address stands in for the local one.
    #[expect(
        clippy::unused_self,
        reason = "The aim of the pattern is to consume self."
    )]
    pub fn into_public(self, address: Multiaddr) -> Public {
        Public {
            local_address: address.clone(),
            address,
        }
    }
}

/// We know a local address that the default gateway can map, and we want to
/// test if the node is publicly reachable without a mapping.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TestIfPublic {
    /// The listen address to map if the node is not publicly reachable.
    local_address: Multiaddr,
}

impl TestIfPublic {
    pub fn into_public(self, address: Multiaddr) -> Public {
        let Self { local_address } = self;
        Public {
            local_address,
            address,
        }
    }

    pub fn into_try_map_address(self) -> TryMapAddress {
        let Self { local_address } = self;
        TryMapAddress {
            addr_to_map: local_address,
        }
    }

    pub const fn local_address(&self) -> &Multiaddr {
        &self.local_address
    }
}

/// The address of the node is known, but it is not publicly reachable. We want
/// to map it to a publicly reachable address one the NAT-box.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TryMapAddress {
    addr_to_map: Multiaddr,
}

impl TryMapAddress {
    pub fn into_test_if_mapped_public(self, new_external_addr: Multiaddr) -> TestIfMappedPublic {
        let Self { addr_to_map } = self;
        TestIfMappedPublic {
            local_address: addr_to_map,
            addr_to_test: new_external_addr,
        }
    }

    #[expect(
        clippy::unused_self,
        reason = "The aim of the pattern is to consume self."
    )]
    pub fn retarget(self, addr_to_map: Multiaddr) -> Self {
        Self { addr_to_map }
    }

    pub fn into_private(self) -> Private {
        let Self { addr_to_map } = self;
        Private {
            local_address: addr_to_map,
        }
    }

    pub fn into_public(self, address: Multiaddr) -> Public {
        let Self { addr_to_map } = self;
        Public {
            local_address: addr_to_map,
            address,
        }
    }

    pub const fn addr_to_map(&self) -> &Multiaddr {
        &self.addr_to_map
    }
}

/// The address of the node is known, it is not publicly reachable, but it
/// has been mapped to Internet-facing address on the NAT-box. We want to
/// test if the outside address of the NAT-box is indeed publicly reachable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TestIfMappedPublic {
    /// The original local address that was mapped
    local_address: Multiaddr,
    /// The external address to test (result of mapping)
    addr_to_test: Multiaddr,
}

impl TestIfMappedPublic {
    pub fn into_mapped_public(self) -> MappedPublic {
        let Self {
            local_address,
            addr_to_test,
        } = self;
        MappedPublic {
            local_address,
            external_address: addr_to_test,
        }
    }

    pub fn into_private(self) -> Private {
        let Self { local_address, .. } = self;
        Private { local_address }
    }

    pub fn into_try_map_address(self) -> TryMapAddress {
        let Self { local_address, .. } = self;
        TryMapAddress {
            addr_to_map: local_address,
        }
    }

    pub fn retarget(self, addr_to_test: Multiaddr) -> Self {
        let Self { local_address, .. } = self;

        Self {
            local_address,
            addr_to_test,
        }
    }

    pub const fn addr_to_test(&self) -> &Multiaddr {
        &self.addr_to_test
    }
}

/// The address of the node is known, it is publicly reachable, and it has been
/// confirmed by the `autonat` client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Public {
    /// The listen address to map if the node loses its public reachability.
    local_address: Multiaddr,
    /// The address that was confirmed to be publicly reachable
    address: Multiaddr,
}

impl Public {
    pub fn into_test_if_public(self) -> TestIfPublic {
        let Self { local_address, .. } = self;
        TestIfPublic { local_address }
    }

    pub fn into_try_map_address(self) -> TryMapAddress {
        let Self { local_address, .. } = self;
        TryMapAddress {
            addr_to_map: local_address,
        }
    }

    /// Tests `addr_to_test`, the address that the gateway mapped the confirmed
    /// address to.
    pub fn into_test_if_mapped_public(self, addr_to_test: Multiaddr) -> TestIfMappedPublic {
        let Self { address, .. } = self;
        TestIfMappedPublic {
            local_address: address,
            addr_to_test,
        }
    }

    pub const fn address(&self) -> &Multiaddr {
        &self.address
    }
}

/// The address of the node is known, it is not publicly reachable, but it has
/// been mapped to a publicly reachable address on the NAT-box, which has been
/// confirmed by the `autonat` client to be publicly reachable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MappedPublic {
    /// The original local address that was mapped
    local_address: Multiaddr,
    /// The external address that is confirmed to be publicly reachable
    external_address: Multiaddr,
}

impl MappedPublic {
    pub fn into_test_if_public(self) -> TestIfPublic {
        let Self { local_address, .. } = self;
        TestIfPublic { local_address }
    }

    pub fn into_private(self) -> Private {
        let Self { local_address, .. } = self;
        Private { local_address }
    }

    pub fn into_try_map_address(self) -> TryMapAddress {
        let Self { local_address, .. } = self;
        TryMapAddress {
            addr_to_map: local_address,
        }
    }

    pub const fn local_address(&self) -> &Multiaddr {
        &self.local_address
    }

    pub const fn external_address(&self) -> &Multiaddr {
        &self.external_address
    }
}

/// The address of the node is known, it is not publicly reachable, and it has
/// not been successfully mapped to a publicly reachable address on the NAT-box.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Private {
    local_address: Multiaddr,
}

impl Private {
    #[expect(
        clippy::unused_self,
        reason = "The aim of the pattern is to consume self."
    )]
    pub fn into_test_if_public(self, new_addr: Multiaddr) -> TestIfPublic {
        TestIfPublic {
            local_address: new_addr,
        }
    }

    #[expect(
        clippy::unused_self,
        reason = "The aim of the pattern is to consume self."
    )]
    pub fn into_try_map_address(self, addr: Multiaddr) -> TryMapAddress {
        TryMapAddress { addr_to_map: addr }
    }

    pub fn into_public(self, address: Multiaddr) -> Public {
        let Self { local_address } = self;
        Public {
            local_address,
            address,
        }
    }

    pub const fn local_address(&self) -> &Multiaddr {
        &self.local_address
    }
}

#[cfg(test)]
pub mod test_utils {
    use super::*;
    use crate::behaviour::nat::state_machine::{OnEvent, State};

    impl Uninitialized {
        pub(crate) fn for_test() -> Box<dyn OnEvent> {
            Box::new(State::<Self>::new())
        }
    }

    impl TestIfPublic {
        pub(crate) fn for_test(addr: Multiaddr) -> Box<dyn OnEvent> {
            Box::new(State::<Self> {
                state: Self {
                    local_address: addr,
                },
            })
        }
    }

    impl TryMapAddress {
        pub(crate) fn for_test(addr: Multiaddr) -> Box<dyn OnEvent> {
            Box::new(State::<Self> {
                state: Self { addr_to_map: addr },
            })
        }
    }

    impl TestIfMappedPublic {
        pub(crate) fn for_test(
            local_address: Multiaddr,
            addr_to_test: Multiaddr,
        ) -> Box<dyn OnEvent> {
            Box::new(State::<Self> {
                state: Self {
                    local_address,
                    addr_to_test,
                },
            })
        }
    }

    impl Public {
        pub(crate) fn for_test(addr: Multiaddr) -> Box<dyn OnEvent> {
            Self::for_test_with_addrs(addr.clone(), addr)
        }

        pub(crate) fn for_test_with_addrs(
            local_address: Multiaddr,
            address: Multiaddr,
        ) -> Box<dyn OnEvent> {
            Box::new(State::<Self> {
                state: Self {
                    local_address,
                    address,
                },
            })
        }
    }

    impl MappedPublic {
        pub(crate) fn for_test(addr: Multiaddr) -> Box<dyn OnEvent> {
            Box::new(State::<Self> {
                state: Self {
                    local_address: addr.clone(),
                    external_address: addr,
                },
            })
        }

        pub(crate) fn for_test_with_addrs(
            local_address: Multiaddr,
            external_address: Multiaddr,
        ) -> Box<dyn OnEvent> {
            Box::new(State::<Self> {
                state: Self {
                    local_address,
                    external_address,
                },
            })
        }
    }

    impl Private {
        pub(crate) fn for_test(addr: Multiaddr) -> Box<dyn OnEvent> {
            Box::new(State::<Self> {
                state: Self {
                    local_address: addr,
                },
            })
        }
    }
}

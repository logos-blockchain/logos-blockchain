use axum::{
    body::Body,
    response::{IntoResponse as _, Response},
};
use futures::{Stream, StreamExt as _};
use http::StatusCode;
use overwatch::DynError;
use serde::Serialize;

pub fn from_stream<T>(stream: impl Stream<Item = T> + Send + 'static) -> Response
where
    T: Serialize,
{
    let stream = stream.map(|item| {
        let mut bytes = serde_json::to_vec(&item)?;
        bytes.push(b'\n');
        Ok::<_, DynError>(bytes)
    });

    let stream_body = Body::from_stream(stream);

    Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "application/x-ndjson")
        .body(stream_body)
        .unwrap()
        .into_response()
}

pub fn from_stream_result<T>(
    stream: impl Stream<Item = Result<T, DynError>> + Send + 'static,
) -> Response
where
    T: Serialize + Send + 'static,
{
    let stream = stream.filter_map(|item| futures::future::ready(item.ok()));
    from_stream(stream)
}

/// Unlike the live-event adapter, a bounded range must not end successfully
/// after losing a block. Propagate the first body/serialization error.
pub fn from_checked_stream<T>(
    stream: impl Stream<Item = Result<T, DynError>> + Send + 'static,
) -> Response
where
    T: Serialize + Send + 'static,
{
    let lines = stream.map(|item| {
        let mut bytes = serde_json::to_vec(&item?)?;
        bytes.push(b'\n');
        Ok::<_, DynError>(bytes)
    });
    let lines = futures::stream::unfold(Some(Box::pin(lines)), async |state| {
        let mut lines = state?;
        let item = lines.next().await?;
        let state = item.is_ok().then_some(lines);
        Some((item, state))
    });
    Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "application/x-ndjson")
        .body(Body::from_stream(lines))
        .unwrap()
        .into_response()
}

#[cfg(test)]
mod tests {
    use axum::body;
    use futures::stream;
    use serde::Serialize;

    use super::*;

    #[derive(Serialize)]
    struct TestData {
        value: i32,
    }

    #[tokio::test]
    async fn test_from_stream_result_ok() {
        let test_data = vec![TestData { value: 1 }, TestData { value: 2 }];
        let stream = stream::iter(test_data.into_iter().map(Ok::<_, DynError>));
        let response = from_stream_result(stream);

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers().get("content-type").unwrap(),
            "application/x-ndjson"
        );

        let body_bytes = body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(
            body_bytes.iter().as_slice(),
            b"{\"value\":1}\n{\"value\":2}\n"
        );
    }

    #[tokio::test]
    async fn legacy_adapter_silently_completes_prefix_after_error() {
        let stream = stream::iter([
            Ok(TestData { value: 1 }),
            Err(std::io::Error::other("missing next block").into()),
        ]);
        let body = from_stream_result(stream).into_body();
        assert_eq!(
            body::to_bytes(body, usize::MAX).await.unwrap().as_ref(),
            b"{\"value\":1}\n"
        );
    }

    #[tokio::test]
    async fn checked_range_body_propagates_error_after_prefix() {
        let stream = stream::iter([
            Ok(TestData { value: 1 }),
            Err(std::io::Error::other("missing next block").into()),
            Ok(TestData { value: 2 }),
        ]);
        let response = from_checked_stream(stream);
        assert_eq!(response.status(), StatusCode::OK);
        let mut body = response.into_body().into_data_stream();
        assert_eq!(
            body.next().await.unwrap().unwrap().as_ref(),
            b"{\"value\":1}\n"
        );
        assert!(body.next().await.unwrap().is_err());
        assert!(body.next().await.is_none());
    }

    #[tokio::test]
    async fn checked_range_healthy_body_is_unchanged() {
        let stream = stream::iter([Ok(TestData { value: 1 }), Ok(TestData { value: 2 })]);
        let response = from_checked_stream(stream);
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap()
                .as_ref(),
            b"{\"value\":1}\n{\"value\":2}\n"
        );
    }

    #[tokio::test]
    async fn test_error_stream_result_err() {
        let error = "Test error";
        let error: DynError = std::io::Error::other(error).into();
        let stream = stream::iter(vec![Err::<TestData, DynError>(error)]);
        let response = from_stream_result(stream);

        assert_eq!(response.status(), StatusCode::OK);
        let body_bytes = body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(body_bytes.iter().as_slice(), b"");
    }
}

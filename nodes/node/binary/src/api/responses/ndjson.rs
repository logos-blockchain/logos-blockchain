use axum::{
    body::Body,
    response::{IntoResponse as _, Response},
};
use futures::{Stream, StreamExt as _};
use http::StatusCode;
use lb_api_service::http::DynError;
use serde::Serialize;

pub fn from_stream<T>(stream: impl Stream<Item = T> + Send + 'static) -> Response
where
    T: Serialize + 'static,
{
    from_stream_propagating_errors(stream.map(Ok))
}

/// Serializes successful items and skips stream errors.
pub fn from_stream_skipping_errors<T>(
    stream: impl Stream<Item = Result<T, DynError>> + Send + 'static,
) -> Response
where
    T: Serialize + Send + 'static,
{
    let stream = stream.filter_map(|item| futures::future::ready(item.ok()));
    from_stream(stream)
}

/// Serializes items and sends errors through the response body.
/// A stream error ends the HTTP response.
pub fn from_stream_propagating_errors<T>(
    stream: impl Stream<Item = Result<T, DynError>> + Send + 'static,
) -> Response
where
    T: Serialize,
{
    let stream = stream.map(|item| {
        let mut bytes = serde_json::to_vec(&item?).map_err(|error| Box::new(error) as DynError)?;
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
    async fn result_stream_skips_errors_and_keeps_later_items() {
        let error: DynError = std::io::Error::other("Missed a block event").into();
        let stream = stream::iter([
            Ok(TestData { value: 1 }),
            Err(error),
            Ok(TestData { value: 2 }),
        ]);
        let response = from_stream_skipping_errors(stream);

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
    async fn response_body_reports_an_error_after_a_good_item() {
        let error: DynError = std::io::Error::other("Failed to read the next block").into();
        let stream = stream::iter([Ok(TestData { value: 1 }), Err(error)]);
        let response = from_stream_propagating_errors(stream);

        assert_eq!(response.status(), StatusCode::OK);
        let mut body = response.into_body().into_data_stream();

        let first = body.next().await.unwrap().unwrap();
        assert_eq!(first.as_ref(), b"{\"value\":1}\n");
        let error = body.next().await.unwrap().unwrap_err();
        assert_eq!(error.to_string(), "Failed to read the next block");
    }
}

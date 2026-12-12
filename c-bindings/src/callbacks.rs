use std::ffi::{CString, c_char};

use futures::{Stream, StreamExt as _};
use serde::Serialize;

/// A type alias for a C callback function.
pub type CCallback<T> = unsafe extern "C" fn(data: T);

/// The callback the `subscribe_to_*` functions take: called with a pointer to a
/// NUL-terminated JSON event, or with null once the stream has ended.
///
/// A Rust function pointer can never be null, while C is free to pass one, so
/// this is an `Option`: it has the same representation as the bare pointer,
/// with `None` standing for null. It is spelled out rather than built from
/// [`CCallback`] because `cbindgen` only recognises the pattern in this form.
pub type EventCallback = Option<unsafe extern "C" fn(data: *const c_char)>;

/// A type alias for a boxed Rust callback function.
pub type BoxedCallback<T> = Box<dyn FnMut(T) + Send + Sync>;

/// Converts a C callback function into a boxed Rust callback that can be called
/// from Rust code.
///
/// # Safety
///
/// The caller must ensure that the C callback function is thread-safe, can be
/// safely called from Rust code, and stays valid for as long as the returned
/// callback may be called.
pub unsafe fn into_boxed_callback<T: 'static>(callback: CCallback<T>) -> BoxedCallback<T> {
    Box::new(move |block: T| unsafe { callback(block) })
}

/// Serializes `value` as JSON and invokes `on_event` with a pointer to the
/// NUL-terminated string. The pointer is only valid for the duration of the
/// callback invocation.
pub fn emit_json<T: Serialize>(value: &T, on_event: &mut BoxedCallback<*const c_char>) {
    let json = CString::new(
        serde_json::to_string(value).expect("Serialization of an event should always succeed"),
    )
    .expect("Event JSON should not contain NUL bytes");
    on_event(json.as_ptr());
}

/// Emits each item of `stream` as JSON, then NULL once the stream ends.
pub async fn emit_stream_as_json<Item: Serialize>(
    stream: impl Stream<Item = Item>,
    mut on_event: BoxedCallback<*const c_char>,
) {
    let mut stream = Box::pin(stream);
    while let Some(item) = stream.next().await {
        emit_json(&item, &mut on_event);
    }
    on_event(std::ptr::null());
}

#[cfg(test)]
mod tests {
    use std::{ffi::CStr, sync::mpsc};

    use super::*;

    #[test]
    fn emit_stream_as_json_emits_each_item_then_null() {
        let (sender, receiver) = mpsc::channel();
        let on_event: BoxedCallback<*const c_char> = Box::new(move |event: *const c_char| {
            let event = if event.is_null() {
                None
            } else {
                Some(
                    unsafe { CStr::from_ptr(event) }
                        .to_str()
                        .unwrap()
                        .to_owned(),
                )
            };
            sender.send(event).unwrap();
        });

        tokio::runtime::Runtime::new()
            .unwrap()
            .block_on(emit_stream_as_json(
                futures::stream::iter([1u64, 2]),
                on_event,
            ));

        assert_eq!(
            receiver.try_iter().collect::<Vec<_>>(),
            vec![Some("1".to_owned()), Some("2".to_owned()), None]
        );
    }
}

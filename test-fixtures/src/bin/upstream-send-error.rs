use fastly::{Backend, Request, Response, http::request::SendErrorCause};

/// Forwards the client request to the backend named by `Viceroy-Backend`, synchronously or, when
/// `Viceroy-Async` is present, through `send_async` and `wait`. A send error answers 504 with the
/// root cause as the body, so a test can check which cause the guest saw.
fn main() {
    let client_req = Request::from_client();
    let backend_name = client_req
        .get_header_str("Viceroy-Backend")
        .expect("No backend header")
        .to_string();
    let backend = Backend::from_name(&backend_name).expect("Could not parse backend name");
    let is_async = client_req.contains_header("Viceroy-Async");

    let result = if is_async {
        client_req
            .send_async(backend)
            .and_then(|pending| pending.wait())
    } else {
        client_req.send(backend)
    };

    match result {
        Ok(resp) => resp.send_to_client(),
        Err(err) => {
            let cause = match err.root_cause() {
                SendErrorCause::HttpResponseTimeout => "http-response-timeout".to_string(),
                other => format!("{other:?}"),
            };
            Response::from_status(504).with_body(cause).send_to_client()
        }
    }
}

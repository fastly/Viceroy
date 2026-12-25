use fastly::{Request, Response};
use fastly_sys::fastly_http_body;
use fastly_sys::fastly_http_req::{self, SendErrorDetail, SendErrorDetailTag};

/// Sends the client request through the raw ABI: send_async_v2, then pending_req_wait_v2 called
/// directly. The SDK's PendingRequest::wait goes through poll, so only this fixture reaches
/// pending_req_wait_v2. A failed wait answers 504 with the detail tag as the body, using
/// "http-response-timeout" for HttpResponseTimeout.
fn main() {
    let client_req = Request::from_client();
    let backend_name = client_req
        .get_header_str("Viceroy-Backend")
        .expect("No backend header")
        .to_string();

    let cause = unsafe {
        let mut req: u32 = 0;
        let _ = fastly_http_req::new(&mut req);
        let method = b"POST";
        let _ = fastly_http_req::method_set(req, method.as_ptr(), method.len());
        let uri = b"/";
        let _ = fastly_http_req::uri_set(req, uri.as_ptr(), uri.len());
        let mut body: u32 = 0;
        let _ = fastly_http_body::new(&mut body);
        let mut pending: u32 = 0;
        let send_status = fastly_http_req::send_async_v2(
            req,
            body,
            backend_name.as_ptr(),
            backend_name.len(),
            0,
            &mut pending,
        );
        assert!(send_status.is_ok(), "send_async_v2 failed");

        let mut detail = SendErrorDetail::uninitialized_all();
        let mut resp: u32 = 0;
        let mut resp_body: u32 = 0;
        let wait_status =
            fastly_http_req::pending_req_wait_v2(pending, &mut detail, &mut resp, &mut resp_body);
        if wait_status.is_ok() {
            "no error".to_string()
        } else if detail.tag == SendErrorDetailTag::HttpResponseTimeout {
            "http-response-timeout".to_string()
        } else {
            format!("{:?}", detail.tag)
        }
    };

    Response::from_status(504).with_body(cause).send_to_client();
}

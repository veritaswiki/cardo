//! OAuth 2.1 & RFC 8414/9728 metadata delegation to `IdentitySlot`.

use super::fail_closed_not_found;
use crate::http_util::{api_err, headers_to_btreemap, read_body_bounded};
use crate::state::KernelState;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::header::{HeaderName, HeaderValue};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use cardo_core::model::ErrorClass;
use std::sync::Arc;

pub(super) async fn oauth_delegate_handler(
    State(state): State<Arc<KernelState>>,
    req: Request,
) -> Response {
    let rt = state.runtime.load();
    let (parts, body) = req.into_parts();
    let method = parts.method.as_str().to_string();
    let path = parts.uri.path().to_string();
    let query = parts.uri.query().map(String::from);
    let headers_map = headers_to_btreemap(&parts.headers);

    let body = match read_body_bounded(&rt, &parts.headers, body).await {
        Ok(b) => b,
        Err(resp) => return resp,
    };

    match rt
        .modules
        .identity()
        .handle_oauth_endpoint(&method, &path, query.as_deref(), &headers_map, &body)
        .await
    {
        Ok(Some(oauth_resp)) => {
            rt.modules.registry().identity.record_success();
            let status = StatusCode::from_u16(oauth_resp.status)
                .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
            let mut resp = Response::new(Body::from(oauth_resp.body));
            *resp.status_mut() = status;
            if let Ok(ct) = HeaderValue::from_str(&oauth_resp.content_type) {
                resp.headers_mut().insert(header::CONTENT_TYPE, ct);
            }
            for (k, v) in oauth_resp.headers {
                if let (Ok(hn), Ok(hv)) = (
                    HeaderName::from_bytes(k.as_bytes()),
                    HeaderValue::from_str(&v),
                ) {
                    resp.headers_mut().insert(hn, hv);
                }
            }
            resp
        }
        Ok(None) => {
            rt.modules.registry().identity.record_success();
            fail_closed_not_found().await.into_response()
        }
        Err(err) => {
            let _ = rt
                .modules
                .registry()
                .identity
                .record_failure_and_maybe_trip();
            api_err(
                &rt,
                StatusCode::INTERNAL_SERVER_ERROR,
                "oauth_error",
                ErrorClass::Internal,
                err.to_string(),
            )
        }
    }
}

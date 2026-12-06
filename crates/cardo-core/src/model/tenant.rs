//! Single-operator account, session, external SSO provider, and scoped operator
//! API token wire DTOs shared across `cardo-kernel` and `web/`.

use crate::config::{ExternalOAuthKind, RegistrationMode};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct AccountUserView {
    pub id: String,
    pub username: String,
    pub email: Option<String>,
    pub display_name: String,
    pub avatar_url: Option<String>,
    pub is_superadmin: bool,
    #[serde(default)]
    pub providers: Vec<String>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ApiTokenView {
    pub id: String,
    pub name: String,
    pub prefix: String,
    #[serde(default)]
    pub scopes: Vec<String>,
    #[serde(default)]
    pub allowed_routes: Vec<String>,
    pub last_used_at: Option<DateTime<Utc>>,
    pub expires_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ApiTokenCreated {
    pub token: ApiTokenView,
    pub secret: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct UserSessionView {
    pub id: String,
    pub user_agent: Option<String>,
    pub current: bool,
    pub created_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct PublicOAuthProviderView {
    pub id: String,
    pub kind: ExternalOAuthKind,
    pub display_name: String,
    pub start_url: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct AuthSessionState {
    pub authenticated: bool,
    pub auth_required: bool,
    pub setup_required: bool,
    pub registration_mode: RegistrationMode,
    pub legacy_admin_mode: bool,
    pub user: Option<AccountUserView>,
    #[serde(default)]
    pub oauth_providers: Vec<PublicOAuthProviderView>,
}

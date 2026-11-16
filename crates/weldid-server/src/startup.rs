//! Checks before serving. See ARCHITECTURE.md ("Instance settings") and
//! THREAT-MODEL.md ("The passkey RP ID is permanent").

use weldid_core::config::Config;
use weldid_store::Store;
use weldid_store::instance_settings::PASSKEYS_RP_ID;

use crate::state::StartupError;

/// Lets an operator change the passkey RP ID on purpose.
pub const ALLOW_RP_ID_CHANGE_ENV: &str = "WELDID_ALLOW_RP_ID_CHANGE";

/// Records `passkeys.rp_id` at first start and refuses to start when the
/// config names another one: every passkey is bound to the RP ID it was
/// registered under, so changing it locks every passkey user out. With
/// `allow_change` (`WELDID_ALLOW_RP_ID_CHANGE=1`) the new value is recorded
/// and a warning logged.
pub async fn check_passkey_rp_id(
    store: &Store,
    config: &Config,
    allow_change: bool,
    now: time::OffsetDateTime,
) -> Result<(), StartupError> {
    let configured = config.passkeys.rp_id.as_str();
    if store
        .insert_instance_setting(store.pool(), PASSKEYS_RP_ID, configured, now)
        .await?
    {
        tracing::info!(rp_id = configured, "passkey RP ID recorded");
        return Ok(());
    }
    let recorded = store
        .instance_setting(PASSKEYS_RP_ID)
        .await?
        .unwrap_or_default();
    if recorded == configured {
        return Ok(());
    }
    if allow_change {
        store
            .replace_instance_setting(store.pool(), PASSKEYS_RP_ID, configured, now)
            .await?;
        tracing::warn!(
            previous = %recorded,
            rp_id = configured,
            "passkey RP ID changed ({ALLOW_RP_ID_CHANGE_ENV}=1): passkeys registered under the previous RP ID no longer work"
        );
        return Ok(());
    }
    Err(StartupError::RpIdChanged {
        recorded,
        configured: configured.to_owned(),
    })
}

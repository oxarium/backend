//! The deployment controller (placeholder while the foundations compile).

use crate::error::AppResult;
use crate::state::AppState;

pub async fn fail_expired(_state: &AppState) -> AppResult<()> {
    Ok(())
}

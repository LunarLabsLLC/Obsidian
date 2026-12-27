use obsidian_sync::org_owner::OrgError;
use obsidian_sync::session::SessionError;
use obsidian_vault::{OrgTrustError, OwnerHandover};

use super::*;

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum HandoverState {
    Due { name: String },
    OwnerKeyMissing,
    NotChecked,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct OrganizationHandover {
    pub organization_id: String,
    pub state: HandoverState,
}

#[uniffi::export]
impl ObsidianStore {
    pub fn unfinished_organization_handovers(
        &self,
        transport: Arc<dyn SyncTransport>,
    ) -> Result<Vec<OrganizationHandover>, ObsidianError> {
        self.with_released_write(|session| {
            let store = &mut session.store;
            if store.linked_server().is_none() {
                return Ok(Vec::new());
            }
            if store.rotation_pending()? || store.pending_linked_epoch()?.is_some() {
                return Err(ObsidianError::RotationRequired);
            }
            self.over_sync(store, transport.as_ref(), |sync, client, store| {
                sync.pull(client, store)?;
                let owned = sync
                    .owned_orgs(client, store)?
                    .ok_or(SessionError::Refused {
                        status: 404,
                        code: None,
                    })?;
                let mut unfinished = Vec::new();
                for org in owned {
                    let state = match sync.check_org(client, store, org, None) {
                        Ok(Some((_, view))) if view.handover == OwnerHandover::Current => continue,
                        Ok(Some((_, view))) => HandoverState::Due {
                            name: view.roster.name().to_owned(),
                        },
                        Err(OrgError::Trust(OrgTrustError::OwnerKeyMissing)) => {
                            HandoverState::OwnerKeyMissing
                        }
                        Ok(None) | Err(_) => HandoverState::NotChecked,
                    };
                    unfinished.push(OrganizationHandover {
                        organization_id: hex(&org.0),
                        state,
                    });
                }
                Ok(unfinished)
            })
        })
    }
}

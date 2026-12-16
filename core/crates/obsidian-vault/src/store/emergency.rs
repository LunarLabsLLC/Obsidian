use obsidian_keys::{EmergencyGrant, EmergencyGrantId, IssuerHead, VerifiedIdentity};

use super::VaultStore;
use crate::{VaultError, VaultId};

impl VaultStore {
    pub fn seal_emergency_grant(
        &self,
        id: EmergencyGrantId,
        vaults: &[VaultId],
        waiting_period_secs: u64,
        owner: &VerifiedIdentity,
        contact: &VerifiedIdentity,
    ) -> Result<EmergencyGrant, VaultError> {
        let owner_keys = self.identity_keys()?;
        let keys = vaults
            .iter()
            .map(|vault| {
                self.vaults
                    .get(vault)
                    .map(|state| &state.key)
                    .ok_or(VaultError::NotFound)
            })
            .collect::<Result<Vec<_>, _>>()?;
        let (seq, hash) = self.registry.head();
        Ok(EmergencyGrant::seal(
            id,
            keys,
            waiting_period_secs,
            IssuerHead { seq, hash },
            (&owner_keys, owner),
            contact,
        )?)
    }
}

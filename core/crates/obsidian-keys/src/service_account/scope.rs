use std::collections::BTreeMap;

use obsidian_model::VaultId;

use crate::{KeyError, Permission, Role};

pub const MAX_SCOPE_VAULTS: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ServiceRole {
    View,
    Edit,
}

impl ServiceRole {
    pub const fn name(self) -> &'static str {
        match self {
            Self::View => "view",
            Self::Edit => "edit",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        [Self::View, Self::Edit]
            .into_iter()
            .find(|role| role.name() == name)
    }

    pub const fn as_role(self) -> Role {
        match self {
            Self::View => Role::View,
            Self::Edit => Role::Edit,
        }
    }

    pub fn try_from_role(role: Role) -> Result<Self, KeyError> {
        match role {
            Role::View => Ok(Self::View),
            Role::Edit => Ok(Self::Edit),
            Role::Manage => Err(KeyError::DisallowedRole),
        }
    }

    pub const fn allows(self, permission: Permission) -> bool {
        match permission {
            Permission::ReadItems => true,
            Permission::WriteItems => matches!(self, Self::Edit),
            Permission::ManageMembers => false,
        }
    }

    pub fn require(self, permission: Permission) -> Result<(), KeyError> {
        match permission {
            Permission::ReadItems => Ok(()),
            Permission::WriteItems if matches!(self, Self::Edit) => Ok(()),
            Permission::WriteItems => Err(KeyError::ReadOnly),
            Permission::ManageMembers => Err(KeyError::DisallowedRole),
        }
    }

    pub(crate) const fn exceeds(self, limit: Self) -> bool {
        matches!((self, limit), (Self::Edit, Self::View))
    }
}

impl TryFrom<Role> for ServiceRole {
    type Error = KeyError;

    fn try_from(role: Role) -> Result<Self, Self::Error> {
        Self::try_from_role(role)
    }
}

impl From<ServiceRole> for Role {
    fn from(role: ServiceRole) -> Self {
        role.as_role()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct VaultScope {
    vault: VaultId,
    role: ServiceRole,
}

impl VaultScope {
    pub fn new(vault: VaultId, role: Role) -> Result<Self, KeyError> {
        Ok(Self {
            vault,
            role: ServiceRole::try_from_role(role)?,
        })
    }

    pub const fn from_service_role(vault: VaultId, role: ServiceRole) -> Self {
        Self { vault, role }
    }

    pub const fn vault(self) -> VaultId {
        self.vault
    }

    pub const fn role(self) -> ServiceRole {
        self.role
    }

    pub const fn allows(self, permission: Permission) -> bool {
        self.role.allows(permission)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceScope {
    vaults: BTreeMap<VaultId, ServiceRole>,
}

impl ServiceScope {
    pub fn new(entries: impl IntoIterator<Item = VaultScope>) -> Result<Self, KeyError> {
        let mut vaults = BTreeMap::new();
        for entry in entries {
            if vaults.insert(entry.vault, entry.role).is_some() {
                return Err(KeyError::InvalidScope);
            }
            if vaults.len() > MAX_SCOPE_VAULTS {
                return Err(KeyError::TooLarge);
            }
        }
        if vaults.is_empty() {
            return Err(KeyError::EmptyScope);
        }
        Ok(Self { vaults })
    }

    pub fn from_roles(
        entries: impl IntoIterator<Item = (VaultId, Role)>,
    ) -> Result<Self, KeyError> {
        let scopes = entries
            .into_iter()
            .map(|(vault, role)| VaultScope::new(vault, role))
            .collect::<Result<Vec<_>, _>>()?;
        Self::new(scopes)
    }

    pub fn role(&self, vault: VaultId) -> Option<ServiceRole> {
        self.vaults.get(&vault).copied()
    }

    pub fn contains(&self, vault: VaultId) -> bool {
        self.vaults.contains_key(&vault)
    }

    pub fn len(&self) -> usize {
        self.vaults.len()
    }

    pub fn is_empty(&self) -> bool {
        self.vaults.is_empty()
    }

    pub fn vaults(&self) -> impl Iterator<Item = VaultScope> + '_ {
        self.vaults
            .iter()
            .map(|(&vault, &role)| VaultScope { vault, role })
    }

    pub fn allows(&self, vault: VaultId, permission: Permission) -> bool {
        self.role(vault).is_some_and(|role| role.allows(permission))
    }

    pub fn require(&self, vault: VaultId, permission: Permission) -> Result<ServiceRole, KeyError> {
        let role = self.role(vault).ok_or(KeyError::VaultOutOfScope)?;
        role.require(permission)?;
        Ok(role)
    }

    pub fn require_write(&self, vault: VaultId) -> Result<(), KeyError> {
        self.require(vault, Permission::WriteItems).map(|_| ())
    }
}

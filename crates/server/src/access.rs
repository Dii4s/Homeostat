//! Droits d'un compte : un rôle de base, plus ceux de ses groupes d'utilisateurs.
//!
//! Un groupe donne, par rubrique, « aucun », « lecture » ou « lecture et modification », sur
//! tout le parc ou sur certains groupes de hosts. Les droits s'additionnent, rien ne se retire.

use crate::db::Db;
use crate::state::{ApiError, ApiResult};
use crate::web::auth::{CurrentUser, Role};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Area {
    /// Fiches, inventaires, groupes de hosts, logiciels, ajout et suppression.
    Hosts,
    Patches,
    Containers,
    /// Politiques et bannissements.
    Policies,
    Alerts,
    Audit,
    Settings,
    Users,
}

impl Area {
    pub const ALL: [Area; 8] = [
        Area::Hosts,
        Area::Patches,
        Area::Containers,
        Area::Policies,
        Area::Alerts,
        Area::Audit,
        Area::Settings,
        Area::Users,
    ];
    /// Rubrique qui porte sur des hosts. Les autres concernent tout le serveur : la liste des
    /// groupes de hosts ne les limite pas.
    pub fn per_host(self) -> bool {
        self <= Area::Alerts
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Right {
    #[default]
    None,
    Read,
    Write,
}

pub type Rights = BTreeMap<Area, Right>;

/// Agir sur une machine sans la voir n'a pas de sens : tout droit sur un host donne la lecture.
pub fn normalize(mut r: Rights) -> Rights {
    if r.iter().any(|(a, l)| a.per_host() && *l > Right::None) {
        let hosts = r.entry(Area::Hosts).or_default();
        *hosts = (*hosts).max(Right::Read);
    }
    r.retain(|_, l| *l > Right::None);
    r
}

#[derive(Debug, Clone)]
pub struct Grant {
    pub rights: Rights,
    /// `None` : tout le parc, hosts sans groupe compris.
    pub groups: Option<BTreeSet<i64>>,
}

#[derive(Debug, Clone, Default)]
pub struct Access {
    pub admin: bool,
    grants: Vec<Grant>,
}

fn role_rights(role: Role) -> Rights {
    let (host, audit) = match role {
        Role::Admin | Role::Custom => return Rights::new(),
        Role::Operator => (Right::Write, Right::Read),
        Role::Viewer => (Right::Read, Right::None),
    };
    Area::ALL
        .into_iter()
        .filter(|a| a.per_host())
        .map(|a| (a, host))
        .chain([(Area::Audit, audit)])
        .collect()
}

impl Access {
    pub fn new(role: Role, mut grants: Vec<Grant>) -> Self {
        grants.push(Grant {
            rights: role_rights(role),
            groups: None,
        });
        Access {
            admin: role == Role::Admin,
            grants,
        }
    }

    fn best(&self, area: Area, keep: impl Fn(&Grant) -> bool) -> Right {
        if self.admin {
            return Right::Write;
        }
        self.grants
            .iter()
            .filter(|g| keep(g))
            .filter_map(|g| g.rights.get(&area).copied())
            .max()
            .unwrap_or_default()
    }

    /// Droit sur les hosts d'un groupe (`None` : hosts sans groupe).
    pub fn on(&self, area: Area, group: Option<i64>) -> Right {
        self.best(area, |g| match (&g.groups, group) {
            (None, _) => true,
            (Some(set), Some(id)) => set.contains(&id),
            (Some(_), None) => false,
        })
    }
    /// Droit sur tout le parc.
    pub fn everywhere(&self, area: Area) -> Right {
        self.best(area, |g| g.groups.is_none() || !area.per_host())
    }
    /// Droit sur une partie du parc au moins.
    pub fn anywhere(&self, area: Area) -> Right {
        self.best(area, |g| {
            !area.per_host() || g.groups.as_ref().is_none_or(|s| !s.is_empty())
        })
    }

    pub fn can_write(&self) -> bool {
        Area::ALL
            .into_iter()
            .any(|a| self.anywhere(a) == Right::Write)
    }

    /// Ce compte a-t-il au moins tous les droits de `other` ? Sinon il ne peut ni les donner,
    /// ni prendre la main sur un compte qui les a.
    pub fn covers(&self, other: &Access) -> bool {
        if self.admin || other.admin {
            return self.admin;
        }
        other.grants.iter().all(|g| {
            g.rights.iter().all(|(area, l)| match &g.groups {
                Some(set) if area.per_host() => {
                    set.iter().all(|id| self.on(*area, Some(*id)) >= *l)
                }
                _ => self.everywhere(*area) >= *l,
            })
        })
    }

    fn map(f: impl Fn(Area) -> Right) -> Value {
        Value::Object(Area::ALL.into_iter().fold(Map::new(), |mut m, a| {
            m.insert(json!(a).as_str().unwrap_or_default().into(), json!(f(a)));
            m
        }))
    }
    /// Droits sur un host, pour l'interface.
    pub fn rights_on(&self, group: Option<i64>) -> Value {
        Self::map(|a| self.on(a, group))
    }
}

impl Serialize for Access {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        json!({
            "admin": self.admin,
            "anywhere": Self::map(|a| self.anywhere(a)),
            "everywhere": Self::map(|a| self.everywhere(a)),
        })
        .serialize(s)
    }
}

/// Droits donnés par des groupes d'utilisateurs.
pub async fn grants(db: &Db, user_groups: &[i64]) -> sqlx::Result<Vec<Grant>> {
    if user_groups.is_empty() {
        return Ok(vec![]);
    }
    let rows: Vec<(String, bool, String)> = sqlx::query_as(
        "SELECT g.rights, g.all_hosts,
                (SELECT json_group_array(h.group_id) FROM user_group_hosts h WHERE h.user_group_id = g.id)
         FROM user_groups g WHERE g.id IN (SELECT value FROM json_each(?))",
    )
    .bind(json!(user_groups).to_string())
    .fetch_all(db)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(rights, all, groups)| Grant {
            // Une donnée illisible ne donne aucun droit.
            rights: normalize(serde_json::from_str(&rights).unwrap_or_default()),
            groups: (!all).then(|| serde_json::from_str(&groups).unwrap_or_default()),
        })
        .collect())
}

pub async fn groups_of(db: &Db, user_id: i64) -> sqlx::Result<Vec<i64>> {
    sqlx::query_scalar("SELECT user_group_id FROM user_group_members WHERE user_id = ?")
        .bind(user_id)
        .fetch_all(db)
        .await
}

pub async fn load(db: &Db, user_id: i64, role: Role) -> sqlx::Result<Access> {
    let groups = if role == Role::Admin {
        vec![]
    } else {
        groups_of(db, user_id).await?
    };
    Ok(Access::new(role, grants(db, &groups).await?))
}

fn enough(have: Right, want: Right) -> ApiResult<()> {
    if have >= want {
        Ok(())
    } else {
        Err(ApiError::forbidden())
    }
}

impl CurrentUser {
    pub fn need_admin(&self) -> ApiResult<()> {
        if self.access.admin {
            Ok(())
        } else {
            Err(ApiError::forbidden())
        }
    }
    /// Droit sur une partie du parc au moins ; la réponse est ensuite filtrée.
    pub fn need(&self, area: Area, want: Right) -> ApiResult<()> {
        enough(self.access.anywhere(area), want)
    }
    pub fn need_everywhere(&self, area: Area, want: Right) -> ApiResult<()> {
        enough(self.access.everywhere(area), want)
    }
    /// Droit sur un host. Un host invisible pour ce compte est « introuvable ».
    pub fn need_on(&self, area: Area, want: Right, group: Option<i64>) -> ApiResult<()> {
        if self.access.on(Area::Hosts, group) < Right::Read {
            return Err(ApiError::not_found());
        }
        enough(self.access.on(area, group), want)
    }

    /// Hosts lisibles pour une rubrique, en JSON : `… IN (SELECT value FROM json_each(?))`.
    pub async fn readable(&self, db: &Db, area: Area) -> sqlx::Result<String> {
        let hosts: Vec<(String, Option<i64>)> = sqlx::query_as("SELECT id, group_id FROM hosts")
            .fetch_all(db)
            .await?;
        let ids: Vec<String> = hosts
            .into_iter()
            .filter(|(_, g)| self.access.on(area, *g) >= Right::Read)
            .map(|(id, _)| id)
            .collect();
        Ok(json!(ids).to_string())
    }
}

/// Rubrique dont dépend un job.
pub fn job_area(kind: &str) -> Area {
    if kind == "containers" {
        Area::Containers
    } else {
        Area::Patches
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn grant(rights: &[(Area, Right)], groups: Option<&[i64]>) -> Grant {
        Grant {
            rights: normalize(rights.iter().copied().collect()),
            groups: groups.map(|g| g.iter().copied().collect()),
        }
    }

    #[test]
    fn roles_keep_their_rights() {
        let v = Access::new(Role::Viewer, vec![]);
        assert_eq!(v.on(Area::Patches, None), Right::Read);
        assert_eq!(v.anywhere(Area::Audit), Right::None);
        assert!(!v.can_write());
        let o = Access::new(Role::Operator, vec![]);
        assert_eq!(o.everywhere(Area::Policies), Right::Write);
        assert_eq!(o.anywhere(Area::Audit), Right::Read);
        assert_eq!(o.anywhere(Area::Users), Right::None);
        assert_eq!(o.anywhere(Area::Settings), Right::None);
        assert!(Access::new(Role::Admin, vec![]).everywhere(Area::Users) == Right::Write);
        assert_eq!(
            Access::new(Role::Custom, vec![]).anywhere(Area::Hosts),
            Right::None
        );
    }

    #[test]
    fn groups_limit_rights_to_their_hosts() {
        let a = Access::new(
            Role::Custom,
            vec![
                grant(&[(Area::Patches, Right::Write)], Some(&[1])),
                grant(
                    &[(Area::Patches, Right::Read), (Area::Settings, Right::Read)],
                    Some(&[2]),
                ),
            ],
        );
        assert_eq!(a.on(Area::Patches, Some(1)), Right::Write);
        assert_eq!(a.on(Area::Patches, Some(2)), Right::Read);
        assert_eq!(a.on(Area::Hosts, Some(1)), Right::Read, "lecture induite");
        assert_eq!(a.on(Area::Hosts, Some(3)), Right::None);
        assert_eq!(a.on(Area::Hosts, None), Right::None);
        assert_eq!(a.everywhere(Area::Patches), Right::None);
        // Rubrique du serveur : pas limitée par les groupes de hosts.
        assert_eq!(a.everywhere(Area::Settings), Right::Read);
        // Un rôle s'ajoute aux groupes.
        let v = Access::new(
            Role::Viewer,
            vec![grant(&[(Area::Patches, Right::Write)], Some(&[1]))],
        );
        assert_eq!(v.on(Area::Patches, Some(1)), Right::Write);
        assert_eq!(v.on(Area::Patches, Some(2)), Right::Read);
    }

    /// Personne ne peut donner, ni récupérer par un autre compte, plus que ce qu'il a.
    #[test]
    fn nobody_can_climb() {
        let admin = Access::new(Role::Admin, vec![]);
        let op = Access::new(Role::Operator, vec![]);
        let users = [(Area::Users, Right::Write), (Area::Patches, Right::Write)];
        let helpdesk = Access::new(Role::Custom, vec![grant(&users, Some(&[1]))]);
        assert!(admin.covers(&admin) && admin.covers(&helpdesk));
        assert!(!helpdesk.covers(&admin) && !helpdesk.covers(&op) && !op.covers(&helpdesk));
        let on = |g: &[i64]| {
            Access::new(
                Role::Custom,
                vec![grant(&[(Area::Patches, Right::Write)], Some(g))],
            )
        };
        assert!(helpdesk.covers(&on(&[1])));
        assert!(!helpdesk.covers(&on(&[1, 2])));
        assert!(!helpdesk.covers(&Access::new(Role::Viewer, vec![])));
        assert!(helpdesk.covers(&Access::new(Role::Custom, vec![])));
    }
}

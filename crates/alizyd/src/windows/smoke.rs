//! Privileged smoke tests against the real Windows APIs. They change the
//! machine's firewall, routes and adapters, so they run only when
//! `ALIZY_WINDOWS_SMOKE=1` (the Windows CI runner, as Administrator), one at
//! a time (`--test-threads=1`).

use super::wfp;
use alizy_core::firewall::{FirewallPlan, NetworkPolicy};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

pub(crate) fn enabled() -> bool {
    std::env::var("ALIZY_WINDOWS_SMOKE").as_deref() == Ok("1")
}

/// Removes every Alizy WFP object when dropped, so a failing test never
/// leaves the runner offline.
pub(crate) struct Cleanup;

impl Drop for Cleanup {
    fn drop(&mut self) {
        let _ = wfp::remove_all();
    }
}

pub(crate) fn kill_switch_plan() -> FirewallPlan {
    FirewallPlan::new(
        &NetworkPolicy {
            kill_switch: true,
            allow_lan: false,
            ..NetworkPolicy::default()
        },
        None,
    )
}

pub(crate) fn can_connect() -> bool {
    let addr: SocketAddr = "1.1.1.1:443".parse().unwrap();
    TcpStream::connect_timeout(&addr, Duration::from_secs(3)).is_ok()
}

#[test]
fn apply_kill_switch_blocks_tcp() {
    if !enabled() {
        return;
    }
    let _c = Cleanup;
    assert!(can_connect(), "runner must be online before the test");
    wfp::apply(&kill_switch_plan(), &wfp::TunnelIds::default()).unwrap();
    assert!(!can_connect(), "kill switch must block outbound TCP");
    wfp::remove_all().unwrap();
    assert!(can_connect(), "removing Alizy's filters must restore connectivity");
}

#[test]
fn apply_is_idempotent_over_existing_sublayer() {
    if !enabled() {
        return;
    }
    let _c = Cleanup;
    let s1 = wfp::apply(&kill_switch_plan(), &wfp::TunnelIds::default()).unwrap();
    let n1 = wfp::owned_count().unwrap();
    let s2 = wfp::apply(&kill_switch_plan(), &wfp::TunnelIds::default()).unwrap();
    let n2 = wfp::owned_count().unwrap();
    assert_eq!(n1, n2, "re-applying must replace, not add");
    assert_eq!(s1.filter_ids.len(), s2.filter_ids.len());
    assert!(wfp::verify(&s2).unwrap());
}

#[test]
fn verify_detects_tamper() {
    if !enabled() {
        return;
    }
    let _c = Cleanup;
    let s = wfp::apply(&kill_switch_plan(), &wfp::TunnelIds::default()).unwrap();
    assert!(wfp::verify(&s).unwrap());
    wfp::delete_by_id(s.filter_ids[0]).unwrap();
    assert!(!wfp::verify(&s).unwrap());
}

#[test]
fn remove_firewall_leaves_zero_filters() {
    if !enabled() {
        return;
    }
    let _c = Cleanup;
    wfp::apply(&kill_switch_plan(), &wfp::TunnelIds::default()).unwrap();
    assert!(wfp::owned_count().unwrap() > 0);
    wfp::remove_all().unwrap();
    assert_eq!(wfp::owned_count().unwrap(), 0);
}

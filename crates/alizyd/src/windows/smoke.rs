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

#[test]
fn routes_added_and_removed() {
    use super::{iface, route};
    use alizy_core::routing::OwnedRoute;
    if !enabled() {
        return;
    }
    let up = iface::best_uplink(false, None).expect("runner has an IPv4 default route");
    let dir = std::env::temp_dir().join(format!("alizy-smoke-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut owned = route::Owned::recover(&dir);
    let r = OwnedRoute {
        prefix: "192.0.2.1/32".parse().unwrap(),
        luid: up.luid,
        next_hop: (!up.next_hop.is_unspecified()).then_some(up.next_hop),
        metric: 0,
    };
    let present = || {
        iface::routes(iface::ANY_FAMILY).iter().any(|row| {
            row.DestinationPrefix.PrefixLength == 32
                && iface::ip_of(&row.DestinationPrefix.Prefix) == Some("192.0.2.1".parse().unwrap())
        })
    };
    assert!(owned.sync(std::slice::from_ref(&r)).is_empty());
    assert!(present());
    // A new Owned (service restart) removes what the record lists.
    drop(owned);
    let _again = route::Owned::recover(&dir);
    assert!(!present());
}

#[test]
fn wireguardnt_adapter_lifecycle() {
    use super::{iface, wireguard};
    use crate::driver::wireguard::WgOps;
    if !enabled() {
        return;
    }
    let dll = std::env::var("ALIZY_WIREGUARD_DLL").expect("ALIZY_WIREGUARD_DLL points at wireguard.dll");
    let wg = wireguard::WinWg::load_from(std::path::Path::new(&dll)).unwrap();
    let text = "[Interface]\nPrivateKey = dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo=\nAddress = 10.66.0.2/32\n\n[Peer]\nPublicKey = 3p7bfXt9wbTTW2HC7OQ1Nz+DQ8hbeGdNrfx+FG+IK08=\nAllowedIPs = 10.66.0.0/24\nEndpoint = 192.0.2.10:51820\n";
    let cfg = alizy_core::config::parse(text).unwrap().config;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        wg.create("AlizySmoke", &cfg, &[Some("192.0.2.10:51820".parse().unwrap())])
            .await
            .unwrap();
        assert!(iface::luid_by_alias("AlizySmoke").is_some());
        let s = wg.stats("AlizySmoke").await.unwrap().unwrap();
        assert_eq!(s.endpoint, Some("192.0.2.10:51820".parse().unwrap()));
        wg.set_endpoint(
            "AlizySmoke",
            "3p7bfXt9wbTTW2HC7OQ1Nz+DQ8hbeGdNrfx+FG+IK08=",
            "192.0.2.11:51820".parse().unwrap(),
        )
        .await
        .unwrap();
        let s = wg.stats("AlizySmoke").await.unwrap().unwrap();
        assert_eq!(s.endpoint, Some("192.0.2.11:51820".parse().unwrap()));
        wireguard::remove("AlizySmoke").unwrap();
        assert!(iface::luid_by_alias("AlizySmoke").is_none());
    });
}

#[test]
fn restricted_child_cannot_write_system_folders() {
    use super::token::{output, Spawn};
    if !enabled() {
        return;
    }
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    let target = std::path::Path::new(&root).join("alizy-restricted-probe.txt");
    let _ = std::fs::remove_file(&target);
    let cmd = std::path::Path::new(&root).join(r"System32\cmd.exe");
    let args = vec!["/c".to_string(), format!("echo x> \"{}\"", target.display())];
    let env = vec![("SystemRoot".to_string(), root.clone())];
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let cwd = std::env::temp_dir();
    let run = |restricted| {
        rt.block_on(output(
            &Spawn {
                exe: &cmd,
                args: &args,
                env: &env,
                cwd: &cwd,
                restricted,
            },
            Duration::from_secs(10),
        ))
        .unwrap()
    };
    run(true);
    assert!(
        !target.exists(),
        "a restricted child must not write to the Windows folder"
    );
    // The same command with the runner's own (administrator) token can.
    run(false);
    assert!(target.exists(), "control: the unrestricted child writes the file");
    let _ = std::fs::remove_file(&target);
}

#[test]
fn defender_rules_added_and_removed() {
    use super::defender;
    if !enabled() {
        return;
    }
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(defender::sync(vec![(39999, 6), (39998, 6), (39998, 17)]))
        .unwrap();
    assert!(defender::exists());
    rt.block_on(defender::sync(vec![])).unwrap();
    assert!(!defender::exists(), "every Alizy rule is removed by name");
}

#[test]
fn kill_switch_off_removes_boot_time_filters_too() {
    if !enabled() {
        return;
    }
    let _c = Cleanup;
    let on = kill_switch_plan();
    let off = FirewallPlan::new(
        &NetworkPolicy {
            kill_switch: false,
            dns_leak_protection: false,
            ..NetworkPolicy::default()
        },
        None,
    );
    wfp::apply(&on, &wfp::TunnelIds::default()).unwrap();
    wfp::apply(&on, &wfp::TunnelIds::default()).unwrap();
    let n = wfp::owned_count().unwrap();
    wfp::apply(&on, &wfp::TunnelIds::default()).unwrap();
    assert_eq!(
        wfp::owned_count().unwrap(),
        n,
        "re-applying must not pile up boot-time filters"
    );
    wfp::apply(&off, &wfp::TunnelIds::default()).unwrap();
    assert_eq!(
        wfp::owned_count().unwrap(),
        0,
        "kill switch off leaves no filter, boot-time ones included"
    );
    assert!(can_connect(), "kill switch off restores connectivity");
    wfp::apply(&on, &wfp::TunnelIds::default()).unwrap();
    wfp::remove_all().unwrap();
    assert_eq!(wfp::owned_count().unwrap(), 0);
    assert!(can_connect());
}

#[test]
fn secure_dir_replaces_a_junction_without_touching_its_target() {
    if !enabled() {
        return;
    }
    let root = std::env::temp_dir().join(format!("alizy-junction-{}", std::process::id()));
    let target = root.join("target");
    let link = root.join("state");
    std::fs::create_dir_all(&target).unwrap();
    std::fs::write(target.join("keep.txt"), b"x").unwrap();
    let ok = std::process::Command::new("cmd")
        .args(["/c", "mklink", "/J"])
        .arg(&link)
        .arg(&target)
        .status()
        .unwrap()
        .success();
    assert!(ok, "mklink /J");
    super::ssh::secure_dir(&link, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)").unwrap();
    let md = std::fs::symlink_metadata(&link).unwrap();
    use std::os::windows::fs::MetadataExt;
    assert_eq!(
        md.file_attributes() & 0x400,
        0,
        "the junction was replaced by a real folder"
    );
    assert!(target.join("keep.txt").exists(), "the junction's target is untouched");
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn reapplying_a_large_split_set_changes_only_the_difference() {
    use alizy_core::split::DirectSets;
    use std::net::Ipv4Addr;
    if !enabled() {
        return;
    }
    let _c = Cleanup;
    let ranges = |n: u32| DirectSets {
        v4: (0..n)
            .map(|i| {
                let a = Ipv4Addr::from(0x0A00_0000 + i * 256);
                (a, Ipv4Addr::from(u32::from(a) + 255))
            })
            .collect(),
        v6: vec![],
    };
    let pol = NetworkPolicy {
        kill_switch: true,
        allow_lan: false,
        ..NetworkPolicy::default()
    };
    let tunnel = alizy_core::firewall::TunnelRules {
        iface: "Alizy".into(),
        endpoints: vec!["203.0.113.5:51820".parse().unwrap()],
        ..Default::default()
    };
    let big = FirewallPlan::with_split(&pol, Some(tunnel.clone()), ranges(2000));
    let s1 = wfp::apply_diff(&big, &wfp::TunnelIds::default(), None).unwrap();
    let t = std::time::Instant::now();
    let s2 = wfp::apply_diff(&big, &wfp::TunnelIds::default(), Some(&s1)).unwrap();
    assert_eq!(s1.keys, s2.keys, "an unchanged plan keeps every filter");
    eprintln!("no-op re-apply of {} filters: {:?}", s2.keys.len(), t.elapsed());
    let bigger = FirewallPlan::with_split(&pol, Some(tunnel), ranges(2001));
    let s3 = wfp::apply_diff(&bigger, &wfp::TunnelIds::default(), Some(&s2)).unwrap();
    let new: Vec<_> = s3.keys.iter().filter(|(k, _)| !s2.keys.contains_key(*k)).collect();
    assert_eq!(
        new.len(),
        3,
        "one more range = its connect, accept and forward filters: {new:?}"
    );
    assert_eq!(wfp::owned_count().unwrap(), s3.keys.len());
}

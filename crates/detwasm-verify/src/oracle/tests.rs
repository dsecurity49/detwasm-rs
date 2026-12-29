#![allow(deprecated)]
use std::collections::{BTreeMap, BTreeSet};

use detwasm_types::SimTimeNs;

use super::*;

#[test]
fn porcupine_accepts_empty_history() {
    let res = LinearizabilityOracle::check(&KvRegisterModel, &[], 100);
    assert_eq!(res, LinearizabilityResult::Linearizable { order: vec![] });
}

#[test]
fn porcupine_accepts_concurrent_linearizable_kv_history_and_rejects_stale_read() {
    // Concurrent Put(k=1, 10) [0..20ms] and Put(k=1, 20) [5..25ms], followed by Get(k=1)->10 [30..40ms]:
    // Linearizable by ordering Put(20) before Put(10).
    let good = vec![
        HistoryOp {
            id: 0,
            client: 1,
            invoke_ns: SimTimeNs::from_ms(0),
            return_ns: Some(SimTimeNs::from_ms(20)),
            input: KvInput::Put { key: 1, val: 10 },
            output: Some(KvOutput::Ack),
        },
        HistoryOp {
            id: 1,
            client: 2,
            invoke_ns: SimTimeNs::from_ms(5),
            return_ns: Some(SimTimeNs::from_ms(25)),
            input: KvInput::Put { key: 1, val: 20 },
            output: Some(KvOutput::Ack),
        },
        HistoryOp {
            id: 2,
            client: 3,
            invoke_ns: SimTimeNs::from_ms(30),
            return_ns: Some(SimTimeNs::from_ms(40)),
            input: KvInput::Get { key: 1 },
            output: Some(KvOutput::Value(Some(10))),
        },
    ];
    match LinearizabilityOracle::check(&KvRegisterModel, &good, 10_000) {
        LinearizabilityResult::Linearizable { order } => {
            assert_eq!(order, vec![1, 0, 2]);
        }
        LinearizabilityResult::NonLinearizable { reason, .. }
        | LinearizabilityResult::Unknown { reason, .. } => {
            panic!("expected linearizable history, got: {reason}");
        }
    }

    // Non-linearizable stale read: Put(10) [0..10], Put(20) [15..25], Get()->10 [30..40].
    let bad = vec![
        HistoryOp {
            id: 0,
            client: 1,
            invoke_ns: SimTimeNs::from_ms(0),
            return_ns: Some(SimTimeNs::from_ms(10)),
            input: KvInput::Put { key: 1, val: 10 },
            output: Some(KvOutput::Ack),
        },
        HistoryOp {
            id: 1,
            client: 2,
            invoke_ns: SimTimeNs::from_ms(15),
            return_ns: Some(SimTimeNs::from_ms(25)),
            input: KvInput::Put { key: 1, val: 20 },
            output: Some(KvOutput::Ack),
        },
        HistoryOp {
            id: 2,
            client: 3,
            invoke_ns: SimTimeNs::from_ms(30),
            return_ns: Some(SimTimeNs::from_ms(40)),
            input: KvInput::Get { key: 1 },
            output: Some(KvOutput::Value(Some(10))),
        },
    ];
    assert!(matches!(
        LinearizabilityOracle::check(&KvRegisterModel, &bad, 10_000),
        LinearizabilityResult::NonLinearizable { .. }
    ));
}

#[test]
fn porcupine_validates_cas_atomicity_and_rejects_double_swap() {
    // Two concurrent CAS(None -> 1) and CAS(None -> 2): one succeeds, the other sees Some(1).
    let valid_cas = vec![
        HistoryOp {
            id: 0,
            client: 1,
            invoke_ns: SimTimeNs::from_ms(0),
            return_ns: Some(SimTimeNs::from_ms(10)),
            input: KvInput::Cas {
                key: 5,
                expected: None,
                new_val: 1,
            },
            output: Some(KvOutput::CasResult {
                swapped: true,
                prev: None,
            }),
        },
        HistoryOp {
            id: 1,
            client: 2,
            invoke_ns: SimTimeNs::from_ms(2),
            return_ns: Some(SimTimeNs::from_ms(12)),
            input: KvInput::Cas {
                key: 5,
                expected: None,
                new_val: 2,
            },
            output: Some(KvOutput::CasResult {
                swapped: false,
                prev: Some(1),
            }),
        },
    ];
    assert!(matches!(
        LinearizabilityOracle::check(&KvRegisterModel, &valid_cas, 1_000),
        LinearizabilityResult::Linearizable { .. }
    ));

    // Broken CAS where both claim swapped=true from None must be rejected.
    let double_swap = vec![
        valid_cas[0].clone(),
        HistoryOp {
            id: 1,
            client: 2,
            invoke_ns: SimTimeNs::from_ms(2),
            return_ns: Some(SimTimeNs::from_ms(12)),
            input: KvInput::Cas {
                key: 5,
                expected: None,
                new_val: 2,
            },
            output: Some(KvOutput::CasResult {
                swapped: true,
                prev: None,
            }),
        },
    ];
    assert!(matches!(
        LinearizabilityOracle::check(&KvRegisterModel, &double_swap, 1_000),
        LinearizabilityResult::NonLinearizable { .. }
    ));
}

#[test]
fn porcupine_accepts_inflight_write_observed_by_subsequent_read() {
    // Client 1 starts Put(k=9, 77) and crashes before receiving response (`return_ns: None`),
    // but Client 2 subsequently reads 77 -> valid iff the in-flight Put linearized.
    let ops = vec![
        HistoryOp {
            id: 0,
            client: 1,
            invoke_ns: SimTimeNs::from_ms(0),
            return_ns: None,
            input: KvInput::Put { key: 9, val: 77 },
            output: Some(KvOutput::Ack),
        },
        HistoryOp {
            id: 1,
            client: 2,
            invoke_ns: SimTimeNs::from_ms(10),
            return_ns: Some(SimTimeNs::from_ms(20)),
            input: KvInput::Get { key: 9 },
            output: Some(KvOutput::Value(Some(77))),
        },
    ];
    match LinearizabilityOracle::check(&KvRegisterModel, &ops, 1_000) {
        LinearizabilityResult::Linearizable { order } => assert_eq!(order, vec![0, 1]),
        other => panic!("expected linearizable with in-flight write, got {other:?}"),
    }
}

#[test]
fn porcupine_reports_search_budget_exhaustion() {
    let ops = vec![
        HistoryOp {
            id: 0,
            client: 1,
            invoke_ns: SimTimeNs::from_ms(0),
            return_ns: Some(SimTimeNs::from_ms(10)),
            input: KvInput::Put { key: 1, val: 1 },
            output: Some(KvOutput::Ack),
        },
        HistoryOp {
            id: 1,
            client: 2,
            invoke_ns: SimTimeNs::from_ms(11),
            return_ns: Some(SimTimeNs::from_ms(20)),
            input: KvInput::Get { key: 1 },
            output: Some(KvOutput::Value(Some(1))),
        },
    ];
    match LinearizabilityOracle::check(&KvRegisterModel, &ops, 1) {
        LinearizabilityResult::Unknown { reason, .. } => {
            assert!(reason.contains("search budget exhausted"));
        }
        other => panic!("expected Unknown budget exhaustion, got {other:?}"),
    }
}

#[test]
fn eventually_oracle_pauses_during_faults_and_fires_after_healthy_bound() {
    let mut oracle = EventuallyOracle::new("leader_elected", 500, true);
    assert!(oracle.observe(SimTimeNs::from_ms(0), false, true).is_none());
    // 2000ms under active partition (heals at t=2000ms) -> paused, must NOT violate.
    assert!(
        oracle
            .observe(SimTimeNs::from_ms(2000), false, false)
            .is_none()
    );
    // 400ms healthy -> still within 500ms bound.
    assert!(
        oracle
            .observe(SimTimeNs::from_ms(2400), false, false)
            .is_none()
    );
    // +200ms healthy (total 600ms > 500ms) -> violation!
    let v = oracle
        .observe(SimTimeNs::from_ms(2600), false, false)
        .expect("must detect liveness violation after healthy bound");
    assert_eq!(v.property, "leader_elected");
    assert_eq!(v.healthy_elapsed_ns, 600_000_000);
}

#[test]
fn eventually_oracle_resets_on_recovery_and_respects_pause_flag() {
    let mut oracle = EventuallyOracle::new("converged", 300, false);
    assert!(
        oracle
            .observe(SimTimeNs::from_ms(0), false, false)
            .is_none()
    );
    // Recovery resets accumulated unmet time back to zero.
    assert!(
        oracle
            .observe(SimTimeNs::from_ms(250), true, false)
            .is_none()
    );
    assert!(
        oracle
            .observe(SimTimeNs::from_ms(500), false, true)
            .is_none()
    );
    // With pause_during_active_faults=false, fault intervals DO count toward the bound
    // starting from when the condition became unmet (t=500ms).
    let v = oracle
        .observe(SimTimeNs::from_ms(850), false, true)
        .expect("must fire when pause_during_active_faults is false");
    assert_eq!(v.healthy_elapsed_ns, 350_000_000);
}

#[test]
fn elle_history_json_export_formats_rw_register_and_list_append_chronologically() {
    let kv_ops = vec![
        HistoryOp {
            id: 0,
            client: 1,
            invoke_ns: SimTimeNs::from_ms(10),
            return_ns: Some(SimTimeNs::from_ms(20)),
            input: KvInput::Put { key: 7, val: 42 },
            output: Some(KvOutput::Ack),
        },
        HistoryOp {
            id: 1,
            client: 2,
            invoke_ns: SimTimeNs::from_ms(15),
            return_ns: Some(SimTimeNs::from_ms(25)),
            input: KvInput::Get { key: 7 },
            output: Some(KvOutput::Value(Some(42))),
        },
        HistoryOp {
            id: 2,
            client: 3,
            invoke_ns: SimTimeNs::from_ms(30),
            return_ns: None,
            input: KvInput::Put { key: 7, val: 99 },
            output: None,
        },
    ];
    let txns = kv_history_to_elle_txns(&kv_ops);
    let json = format_elle_history_json(&txns).unwrap();
    let parsed: Vec<serde_json::Value> = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed.len(), 6);
    assert_eq!(parsed[0]["index"], 0);
    assert_eq!(parsed[0]["type"], "invoke");
    assert_eq!(parsed[0]["f"], "txn");
    assert_eq!(parsed[0]["value"], serde_json::json!([["w", 7, 42]]));
    // Client 2's invoke at 15ms has null read value before completion.
    assert_eq!(parsed[1]["type"], "invoke");
    assert_eq!(parsed[1]["value"], serde_json::json!([["r", 7, null]]));
    // Client 2's ok at 25ms carries observed value 42.
    assert_eq!(parsed[3]["type"], "ok");
    assert_eq!(parsed[3]["value"], serde_json::json!([["r", 7, 42]]));
    // Client 3 crashed -> info entry.
    assert_eq!(parsed[5]["type"], "info");

    // Also verify list-append transactions serialize cleanly.
    let append_txns = vec![ElleTxnOp {
        client: 0,
        invoke_ns: SimTimeNs(100),
        return_ns: Some(SimTimeNs(200)),
        status: ElleTxnStatus::Ok,
        ops: vec![
            ElleMicroOp::Append {
                key: 1,
                value: serde_json::json!(10),
            },
            ElleMicroOp::Read {
                key: 1,
                value: Some(serde_json::json!([10])),
            },
        ],
    }];
    let append_json = format_elle_history_json(&append_txns).unwrap();
    let append_parsed: Vec<serde_json::Value> = serde_json::from_str(&append_json).unwrap();
    assert_eq!(
        append_parsed[1]["value"],
        serde_json::json!([["append", 1, 10], ["r", 1, [10]]])
    );
}

#[test]
fn elle_checker_detects_g0_g1a_g1b_g1c_g2_write_skew_and_strict_serializability() {
    // 1. G1a: Aborted read
    let g1a = vec![
        ElleTxnOp {
            client: 0,
            invoke_ns: SimTimeNs(1),
            return_ns: Some(SimTimeNs(5)),
            status: ElleTxnStatus::Fail,
            ops: vec![ElleMicroOp::Write {
                key: 1,
                value: serde_json::json!(99),
            }],
        },
        ElleTxnOp {
            client: 1,
            invoke_ns: SimTimeNs(2),
            return_ns: Some(SimTimeNs(6)),
            status: ElleTxnStatus::Ok,
            ops: vec![ElleMicroOp::Read {
                key: 1,
                value: Some(serde_json::json!(99)),
            }],
        },
    ];
    let rep = check_elle_isolation(&g1a);
    assert!(
        rep.anomalies
            .iter()
            .any(|a| matches!(a, IsolationAnomaly::G1aAbortedRead { .. }))
    );

    // 2. G1b: Intermediate read
    let g1b = vec![
        ElleTxnOp {
            client: 0,
            invoke_ns: SimTimeNs(1),
            return_ns: Some(SimTimeNs(10)),
            status: ElleTxnStatus::Ok,
            ops: vec![
                ElleMicroOp::Write {
                    key: 1,
                    value: serde_json::json!(10),
                },
                ElleMicroOp::Write {
                    key: 1,
                    value: serde_json::json!(20),
                },
            ],
        },
        ElleTxnOp {
            client: 1,
            invoke_ns: SimTimeNs(3),
            return_ns: Some(SimTimeNs(6)),
            status: ElleTxnStatus::Ok,
            ops: vec![ElleMicroOp::Read {
                key: 1,
                value: Some(serde_json::json!(10)),
            }],
        },
    ];
    let rep_b = check_elle_isolation(&g1b);
    assert!(
        rep_b
            .anomalies
            .iter()
            .any(|a| matches!(a, IsolationAnomaly::G1bIntermediateRead { .. }))
    );

    // 3. G2-item (Write Skew under Snapshot Isolation):
    // T0 reads x=None, writes y=1; T1 reads y=None, writes x=2 -> T0 -rw-> T1 -rw-> T0!
    let g2 = vec![
        ElleTxnOp {
            client: 0,
            invoke_ns: SimTimeNs(1),
            return_ns: Some(SimTimeNs(10)),
            status: ElleTxnStatus::Ok,
            ops: vec![
                ElleMicroOp::Read {
                    key: 1,
                    value: None,
                },
                ElleMicroOp::Write {
                    key: 2,
                    value: serde_json::json!(1),
                },
            ],
        },
        ElleTxnOp {
            client: 1,
            invoke_ns: SimTimeNs(2),
            return_ns: Some(SimTimeNs(11)),
            status: ElleTxnStatus::Ok,
            ops: vec![
                ElleMicroOp::Read {
                    key: 2,
                    value: None,
                },
                ElleMicroOp::Write {
                    key: 1,
                    value: serde_json::json!(2),
                },
            ],
        },
    ];
    let rep_g2 = check_elle_isolation(&g2);
    assert!(
        rep_g2
            .anomalies
            .iter()
            .any(|a| matches!(a, IsolationAnomaly::G2ItemWriteSkew { .. })),
        "expected G2-item write skew, got {:?}",
        rep_g2.anomalies
    );

    // 4. G0 Dirty Write (list-append cycle of ww edges):
    // T0 appends 1 to x, 2 to y; T1 appends 3 to x, 4 to y;
    // Reader sees x=[1,3] (T0->T1) and y=[4,2] (T1->T0)!
    let g0 = vec![
        ElleTxnOp {
            client: 0,
            invoke_ns: SimTimeNs(1),
            return_ns: Some(SimTimeNs(5)),
            status: ElleTxnStatus::Ok,
            ops: vec![
                ElleMicroOp::Append {
                    key: 1,
                    value: serde_json::json!(1),
                },
                ElleMicroOp::Append {
                    key: 2,
                    value: serde_json::json!(2),
                },
            ],
        },
        ElleTxnOp {
            client: 1,
            invoke_ns: SimTimeNs(1),
            return_ns: Some(SimTimeNs(5)),
            status: ElleTxnStatus::Ok,
            ops: vec![
                ElleMicroOp::Append {
                    key: 1,
                    value: serde_json::json!(3),
                },
                ElleMicroOp::Append {
                    key: 2,
                    value: serde_json::json!(4),
                },
            ],
        },
        ElleTxnOp {
            client: 2,
            invoke_ns: SimTimeNs(6),
            return_ns: Some(SimTimeNs(9)),
            status: ElleTxnStatus::Ok,
            ops: vec![
                ElleMicroOp::Read {
                    key: 1,
                    value: Some(serde_json::json!([1, 3])),
                },
                ElleMicroOp::Read {
                    key: 2,
                    value: Some(serde_json::json!([4, 2])),
                },
            ],
        },
    ];
    let rep_g0 = check_elle_isolation(&g0);
    assert!(
        rep_g0
            .anomalies
            .iter()
            .any(|a| matches!(a, IsolationAnomaly::G0DirtyWrite { .. })),
        "expected G0 dirty write, got {:?}",
        rep_g0.anomalies
    );

    // 5. Clean strictly-serializable list-append history passes with 0 anomalies.
    let clean = vec![
        ElleTxnOp {
            client: 0,
            invoke_ns: SimTimeNs(1),
            return_ns: Some(SimTimeNs(5)),
            status: ElleTxnStatus::Ok,
            ops: vec![ElleMicroOp::Append {
                key: 1,
                value: serde_json::json!(1),
            }],
        },
        ElleTxnOp {
            client: 1,
            invoke_ns: SimTimeNs(6),
            return_ns: Some(SimTimeNs(10)),
            status: ElleTxnStatus::Ok,
            ops: vec![
                ElleMicroOp::Read {
                    key: 1,
                    value: Some(serde_json::json!([1])),
                },
                ElleMicroOp::Append {
                    key: 1,
                    value: serde_json::json!(2),
                },
            ],
        },
        ElleTxnOp {
            client: 2,
            invoke_ns: SimTimeNs(11),
            return_ns: Some(SimTimeNs(15)),
            status: ElleTxnStatus::Ok,
            ops: vec![ElleMicroOp::Read {
                key: 1,
                value: Some(serde_json::json!([1, 2])),
            }],
        },
    ];
    assert!(check_elle_isolation(&clean).is_strictly_serializable());
}

#[test]
fn linearizability_rejects_inverted_interval_and_elle_detects_fractured_append_and_empty_rw() {
    let inverted = vec![HistoryOp {
        id: 1,
        client: 0,
        invoke_ns: SimTimeNs(500),
        return_ns: Some(SimTimeNs(100)),
        input: KvInput::Get { key: 1 },
        output: Some(KvOutput::Value(None)),
    }];
    assert!(matches!(
        LinearizabilityOracle::check(&KvRegisterModel, &inverted, 100),
        LinearizabilityResult::NonLinearizable { .. }
    ));

    // Fractured list-append: T0 appends 1, T1 appends 2, T2 reads [1, 2], T3 reads [2, 1] -> G0!
    let fractured = vec![
        ElleTxnOp {
            client: 0,
            invoke_ns: SimTimeNs(10),
            return_ns: Some(SimTimeNs(20)),
            status: ElleTxnStatus::Ok,
            ops: vec![ElleMicroOp::Append {
                key: 1,
                value: serde_json::json!(1),
            }],
        },
        ElleTxnOp {
            client: 1,
            invoke_ns: SimTimeNs(10),
            return_ns: Some(SimTimeNs(20)),
            status: ElleTxnStatus::Ok,
            ops: vec![ElleMicroOp::Append {
                key: 1,
                value: serde_json::json!(2),
            }],
        },
        ElleTxnOp {
            client: 2,
            invoke_ns: SimTimeNs(30),
            return_ns: Some(SimTimeNs(40)),
            status: ElleTxnStatus::Ok,
            ops: vec![ElleMicroOp::Read {
                key: 1,
                value: Some(serde_json::json!([1, 2])),
            }],
        },
        ElleTxnOp {
            client: 3,
            invoke_ns: SimTimeNs(30),
            return_ns: Some(SimTimeNs(40)),
            status: ElleTxnStatus::Ok,
            ops: vec![ElleMicroOp::Read {
                key: 1,
                value: Some(serde_json::json!([2, 1])),
            }],
        },
    ];
    let rep = check_elle_isolation(&fractured);
    assert!(
        rep.anomalies
            .iter()
            .any(|a| matches!(a, IsolationAnomaly::G0DirtyWrite { .. })),
        "expected G0DirtyWrite on fractured list-append, got {:?}",
        rep.anomalies
    );
}

#[test]
fn elle_promotes_observed_info_writer_and_virtual_rt_spine_catches_stale_read() {
    // T0 (`:info`, crashed client) writes k=1 -> 42 and k=2 -> 100.
    // T1 (`:ok`) reads k=1 -> 42 (proving T0 committed!), writes k=1 -> 43.
    // T2 (`:ok`) reads k=2 -> 100 and reads k=1 -> 42? Better: circular wr between T0 (:info) and T1 (:ok).
    // T0 (`:info`) reads k=2 -> 20, writes k=1 -> 10.
    // T1 (`:ok`) reads k=1 -> 10 (promotes T0!), writes k=2 -> 20 -> G1c cycle T0 -> T1 -> T0!
    let info_cycle = vec![
        ElleTxnOp {
            client: 0,
            invoke_ns: SimTimeNs(10),
            return_ns: None,
            status: ElleTxnStatus::Info,
            ops: vec![
                ElleMicroOp::Read {
                    key: 2,
                    value: Some(serde_json::json!(20)),
                },
                ElleMicroOp::Write {
                    key: 1,
                    value: serde_json::json!(10),
                },
            ],
        },
        ElleTxnOp {
            client: 1,
            invoke_ns: SimTimeNs(12),
            return_ns: Some(SimTimeNs(25)),
            status: ElleTxnStatus::Ok,
            ops: vec![
                ElleMicroOp::Read {
                    key: 1,
                    value: Some(serde_json::json!(10)),
                },
                ElleMicroOp::Write {
                    key: 2,
                    value: serde_json::json!(20),
                },
            ],
        },
    ];
    let rep = check_elle_isolation(&info_cycle);
    assert!(
        rep.anomalies
            .iter()
            .any(|a| matches!(a, IsolationAnomaly::G1cCircularInfoFlow { .. })),
        "expected observed :info writer promotion to catch G1c, got {:?}",
        rep.anomalies
    );

    // Large-N Virtual Rt-Spine test: 400 sequential transactions + 1 stale read violating strict serializability.
    let mut txns = Vec::with_capacity(402);
    for i in 0..400u64 {
        txns.push(ElleTxnOp {
            client: (i % 4) as u32,
            invoke_ns: SimTimeNs(i * 10 + 1),
            return_ns: Some(SimTimeNs(i * 10 + 5)),
            status: ElleTxnStatus::Ok,
            ops: vec![ElleMicroOp::Write {
                key: 100 + i as i64,
                value: serde_json::json!(i),
            }],
        });
    }
    // T_write at [5000..5010] appends 1 to key 7; T_stale at [6000..6010] reads empty None on key 7!
    txns.push(ElleTxnOp {
        client: 0,
        invoke_ns: SimTimeNs(5000),
        return_ns: Some(SimTimeNs(5010)),
        status: ElleTxnStatus::Ok,
        ops: vec![ElleMicroOp::Append {
            key: 7,
            value: serde_json::json!(1),
        }],
    });
    txns.push(ElleTxnOp {
        client: 1,
        invoke_ns: SimTimeNs(6000),
        return_ns: Some(SimTimeNs(6010)),
        status: ElleTxnStatus::Ok,
        ops: vec![ElleMicroOp::Read {
            key: 7,
            value: None,
        }],
    });
    let spine_rep = check_elle_isolation(&txns);
    // Edge count must be linear O(N) (< 5*N), NOT quadratic O(N^2) (~80,000).
    assert!(
        spine_rep.dsg_edges < 2_000,
        "Virtual Rt-Spine must keep edges O(N), got {}",
        spine_rep.dsg_edges
    );
    assert!(
        spine_rep.anomalies.iter().any(|a| match a {
            IsolationAnomaly::StrongSiViolation { cycle } => {
                // Virtual spine nodes (>= txns.len()) must be stripped from reported cycle.
                !cycle.is_empty() && cycle.iter().all(|&u| u < txns.len())
            }
            _ => false,
        }),
        "expected StrongSiViolation cycle with virtual spine nodes stripped, got {:?}",
        spine_rep.anomalies
    );
}

#[test]
fn elle_v2_detects_gsia_gsib_gnonadjacent_and_warnings() {
    // 1. G-SIa (Start-ordered Interference): 0 rw edges in SSG (T0 -rt-> T1 -ww-> T0).
    // T0 commits [1..10] appending 10; T1 starts later [20..30] appending 20; T2 reads [20, 10] => T1 -ww-> T0.
    let gsia = vec![
        ElleTxnOp {
            client: 0,
            invoke_ns: SimTimeNs(1),
            return_ns: Some(SimTimeNs(10)),
            status: ElleTxnStatus::Ok,
            ops: vec![ElleMicroOp::Append {
                key: 1,
                value: serde_json::json!(10),
            }],
        },
        ElleTxnOp {
            client: 1,
            invoke_ns: SimTimeNs(20),
            return_ns: Some(SimTimeNs(30)),
            status: ElleTxnStatus::Ok,
            ops: vec![ElleMicroOp::Append {
                key: 1,
                value: serde_json::json!(20),
            }],
        },
        ElleTxnOp {
            client: 2,
            invoke_ns: SimTimeNs(40),
            return_ns: Some(SimTimeNs(45)),
            status: ElleTxnStatus::Ok,
            ops: vec![ElleMicroOp::Read {
                key: 1,
                value: Some(serde_json::json!([20, 10])),
            }],
        },
    ];
    let rep_a = check_elle_isolation(&gsia);
    assert!(
        rep_a.is_snapshot_isolated(),
        "rt-only cycle is valid Adya SI"
    );
    assert!(!rep_a.is_strong_snapshot_isolated());
    assert!(
        rep_a
            .anomalies
            .iter()
            .any(|a| matches!(a, IsolationAnomaly::StrongSiViolation { .. })),
        "expected StrongSiViolation, got {:?}",
        rep_a.anomalies
    );
    assert!(
        !rep_a
            .anomalies
            .iter()
            .any(|a| matches!(a, IsolationAnomaly::GSingleReadSkew { .. })),
        "G-SIa must not duplicate GSingleReadSkew: {:?}",
        rep_a.anomalies
    );

    // 2. G-SIb (Start-ordered Missed Version): 1 rw edge in SSG (T0 -rt-> T1 -rw-> T0).
    let gsib = vec![
        ElleTxnOp {
            client: 0,
            invoke_ns: SimTimeNs(1),
            return_ns: Some(SimTimeNs(10)),
            status: ElleTxnStatus::Ok,
            ops: vec![ElleMicroOp::Write {
                key: 1,
                value: serde_json::json!(1),
            }],
        },
        ElleTxnOp {
            client: 1,
            invoke_ns: SimTimeNs(20),
            return_ns: Some(SimTimeNs(30)),
            status: ElleTxnStatus::Ok,
            ops: vec![ElleMicroOp::Read {
                key: 1,
                value: None,
            }],
        },
    ];
    let rep_b = check_elle_isolation(&gsib);
    assert!(
        rep_b.is_snapshot_isolated(),
        "stale real-time read is valid Adya SI"
    );
    assert!(!rep_b.is_strong_snapshot_isolated());
    assert!(
        rep_b
            .anomalies
            .iter()
            .any(|a| matches!(a, IsolationAnomaly::StrongSiViolation { .. })),
        "expected StrongSiViolation, got {:?}",
        rep_b.anomalies
    );

    // 2b. Concurrent Read Skew (G-single in DSG) emits GSingleReadSkew without duplicating G-SIb.
    let gsingle = vec![
        ElleTxnOp {
            client: 0,
            invoke_ns: SimTimeNs(1),
            return_ns: Some(SimTimeNs(10)),
            status: ElleTxnStatus::Ok,
            ops: vec![
                ElleMicroOp::Write {
                    key: 1,
                    value: serde_json::json!(1),
                },
                ElleMicroOp::Write {
                    key: 2,
                    value: serde_json::json!(2),
                },
            ],
        },
        ElleTxnOp {
            client: 1,
            invoke_ns: SimTimeNs(2),
            return_ns: Some(SimTimeNs(11)),
            status: ElleTxnStatus::Ok,
            ops: vec![
                ElleMicroOp::Read {
                    key: 1,
                    value: None,
                },
                ElleMicroOp::Read {
                    key: 2,
                    value: Some(serde_json::json!(2)),
                },
            ],
        },
    ];
    let rep_single = check_elle_isolation(&gsingle);
    assert_eq!(
        rep_single.anomalies.len(),
        1,
        "concurrent read skew must emit only GSingleReadSkew: {:?}",
        rep_single.anomalies
    );
    assert!(matches!(
        rep_single.anomalies[0],
        IsolationAnomaly::GSingleReadSkew { .. }
    ));

    // 3. G-nonadjacent (Long Fork / SI violation with >= 2 non-adjacent rw edges):
    // T0 writes x=1; T1 writes y=2;
    // T2 reads x=1, y=None (T0 -wr-> T2 -rw-> T1);
    // T3 reads y=2, x=None (T1 -wr-> T3 -rw-> T0).
    let long_fork = vec![
        ElleTxnOp {
            client: 0,
            invoke_ns: SimTimeNs(1),
            return_ns: Some(SimTimeNs(5)),
            status: ElleTxnStatus::Ok,
            ops: vec![ElleMicroOp::Write {
                key: 1,
                value: serde_json::json!(1),
            }],
        },
        ElleTxnOp {
            client: 1,
            invoke_ns: SimTimeNs(1),
            return_ns: Some(SimTimeNs(5)),
            status: ElleTxnStatus::Ok,
            ops: vec![ElleMicroOp::Write {
                key: 2,
                value: serde_json::json!(2),
            }],
        },
        ElleTxnOp {
            client: 2,
            invoke_ns: SimTimeNs(2),
            return_ns: Some(SimTimeNs(8)),
            status: ElleTxnStatus::Ok,
            ops: vec![
                ElleMicroOp::Read {
                    key: 1,
                    value: Some(serde_json::json!(1)),
                },
                ElleMicroOp::Read {
                    key: 2,
                    value: None,
                },
            ],
        },
        ElleTxnOp {
            client: 3,
            invoke_ns: SimTimeNs(2),
            return_ns: Some(SimTimeNs(8)),
            status: ElleTxnStatus::Ok,
            ops: vec![
                ElleMicroOp::Read {
                    key: 2,
                    value: Some(serde_json::json!(2)),
                },
                ElleMicroOp::Read {
                    key: 1,
                    value: None,
                },
            ],
        },
    ];
    let rep_lf = check_elle_isolation(&long_fork);
    assert!(
        rep_lf
            .anomalies
            .iter()
            .any(|a| matches!(a, IsolationAnomaly::GNonAdjacent { .. })),
        "expected G-nonadjacent (Long Fork), got {:?}",
        rep_lf.anomalies
    );

    // 4. NonUniqueValue & IntraTxnOverwrite warnings without false cycle.
    let warn_txns = vec![
        ElleTxnOp {
            client: 0,
            invoke_ns: SimTimeNs(1),
            return_ns: Some(SimTimeNs(5)),
            status: ElleTxnStatus::Ok,
            ops: vec![
                ElleMicroOp::Write {
                    key: 9,
                    value: serde_json::json!(1),
                },
                ElleMicroOp::Write {
                    key: 9,
                    value: serde_json::json!(42),
                },
            ],
        },
        ElleTxnOp {
            client: 1,
            invoke_ns: SimTimeNs(10),
            return_ns: Some(SimTimeNs(15)),
            status: ElleTxnStatus::Ok,
            ops: vec![ElleMicroOp::Write {
                key: 9,
                value: serde_json::json!(42),
            }],
        },
    ];
    let rep_w = check_elle_isolation(&warn_txns);
    assert!(rep_w.is_strictly_serializable());
    assert!(
        rep_w
            .warnings
            .iter()
            .any(|w| matches!(w, ElleHistoryWarning::NonUniqueValue { key: 9, .. }))
    );
    assert!(rep_w.warnings.iter().any(|w| matches!(
        w,
        ElleHistoryWarning::IntraTxnOverwrite {
            txn: 0,
            key: 9,
            write_count: 2
        }
    )));
}

#[test]
fn elle_v2_csr_100k_txns_fast_and_compact() {
    assert_eq!(std::mem::size_of::<CompactEdge>(), 8);
    let n = 100_000usize;
    let mut txns = Vec::with_capacity(n);
    for i in 0..n {
        let t = (i as u64) * 10;
        txns.push(ElleTxnOp {
            client: (i % 8) as u32,
            invoke_ns: SimTimeNs(t + 1),
            return_ns: Some(SimTimeNs(t + 5)),
            status: ElleTxnStatus::Ok,
            ops: vec![ElleMicroOp::Write {
                key: (i % 1_000) as i64,
                value: serde_json::json!(i as i64),
            }],
        });
    }
    let rep = check_elle_isolation(&txns);
    assert!(rep.is_strictly_serializable());
    assert_eq!(rep.txns_analyzed, n);
    // Linear O(N) Virtual Rt-Spine edges (~3*N), well under 5*N.
    assert!(rep.dsg_edges < n * 4, "dsg_edges={}", rep.dsg_edges);
}

#[test]
fn elle_v2_virtual_rt_spine_matches_exact_dense_rt_on_randomized_histories() {
    // Deterministic SplitMix64 generator for 40 randomized histories of 28 txns each.
    let mut rng = 0x517c_c1b7_2722_0a95u64;
    let mut next_u64 = || {
        rng = rng.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = rng;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    };

    for trial in 0..40usize {
        let n = 28usize;
        let mut txns = Vec::with_capacity(n);
        let mut written_vals: Vec<(i64, i64)> = Vec::new();
        for i in 0..n {
            let start = (next_u64() % 100) + 1;
            let dur = (next_u64() % 20) + 1;
            let key = (next_u64() % 5) as i64;
            let mut ops = Vec::new();
            if !written_vals.is_empty() && (next_u64() % 3) != 0 {
                let pick = (next_u64() as usize) % written_vals.len();
                let (rk, rv) = written_vals[pick];
                ops.push(ElleMicroOp::Read {
                    key: rk,
                    value: if (next_u64() % 5) == 0 {
                        None
                    } else {
                        Some(serde_json::json!(rv))
                    },
                });
            }
            let val = (trial * 100 + i + 1) as i64;
            ops.push(ElleMicroOp::Write {
                key,
                value: serde_json::json!(val),
            });
            written_vals.push((key, val));
            txns.push(ElleTxnOp {
                client: (i % 4) as u32,
                invoke_ns: SimTimeNs(start),
                return_ns: Some(SimTimeNs(start + dur)),
                status: ElleTxnStatus::Ok,
                ops,
            });
        }

        let rep = check_elle_isolation(&txns);
        // Independently verify exact O(N^2) dense Rt + data edges has a cycle iff !rep.is_strictly_serializable().
        let mut val_map: BTreeMap<(i64, i64), usize> = BTreeMap::new();
        for (ti, txn) in txns.iter().enumerate() {
            for op in &txn.ops {
                if let ElleMicroOp::Write { key, value } = op
                    && let Some(v) = value.as_i64()
                {
                    val_map.insert((*key, v), ti);
                }
            }
        }
        let mut dense_raw: Vec<(u32, u32, u8)> = Vec::new();
        let mut key_ww: BTreeMap<i64, Vec<(usize, usize)>> = BTreeMap::new();
        let mut key_writers: BTreeMap<i64, Vec<usize>> = BTreeMap::new();
        for (ti, txn) in txns.iter().enumerate() {
            let mut read_w: BTreeMap<i64, Vec<usize>> = BTreeMap::new();
            for op in &txn.ops {
                match op {
                    ElleMicroOp::Read {
                        key,
                        value: Some(v),
                    } => {
                        if let Some(iv) = v.as_i64()
                            && let Some(&w) = val_map.get(&(*key, iv))
                            && w != ti
                        {
                            dense_raw.push((w as u32, ti as u32, EDGE_WR));
                            read_w.entry(*key).or_default().push(w);
                        }
                    }
                    ElleMicroOp::Write { key, .. } => {
                        key_writers.entry(*key).or_default().push(ti);
                        if let Some(prevs) = read_w.get(key) {
                            for &w in prevs {
                                if w != ti {
                                    dense_raw.push((w as u32, ti as u32, EDGE_WW));
                                    key_ww.entry(*key).or_default().push((w, ti));
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        for (ti, txn) in txns.iter().enumerate() {
            for op in &txn.ops {
                if let ElleMicroOp::Read { key, value } = op {
                    match value {
                        None => {
                            if let Some(ws) = key_writers.get(key) {
                                for &w in ws {
                                    if w != ti {
                                        dense_raw.push((ti as u32, w as u32, EDGE_RW));
                                    }
                                }
                            }
                        }
                        Some(v) => {
                            if let Some(iv) = v.as_i64()
                                && let Some(&w) = val_map.get(&(*key, iv))
                                && let Some(wws) = key_ww.get(key)
                            {
                                for &(a, b) in wws {
                                    if a == w && b != ti {
                                        dense_raw.push((ti as u32, b as u32, EDGE_RW));
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        // Exact O(N^2) dense pairwise Rt edges:
        for (i, ti_txn) in txns.iter().enumerate() {
            let ret_i = ti_txn.return_ns.unwrap().0;
            for (j, tj_txn) in txns.iter().enumerate() {
                if i != j && ret_i < tj_txn.invoke_ns.0 {
                    dense_raw.push((i as u32, j as u32, EDGE_RT));
                }
            }
        }
        let dense_dsg = CompactDsg::from_raw_edges(n, dense_raw);
        let dense_cyclic =
            !find_all_nontrivial_sccs_csr(&dense_dsg, n, EDGE_WW | EDGE_WR | EDGE_RW | EDGE_RT)
                .is_empty();
        assert_eq!(
            !rep.is_strictly_serializable(),
            dense_cyclic,
            "Virtual Rt-Spine disagreed with exact O(N^2) dense Rt on trial {trial}"
        );
    }
}

#[test]
fn porcupine_v2_key_partitioned_10k_ops_and_witness_on_failure() {
    // 10,000 operations across 200 disjoint keys (50 ops per key with concurrent reads/writes).
    let num_keys = 200i32;
    let ops_per_key = 50usize;
    let mut ops = Vec::with_capacity((num_keys as usize) * ops_per_key);
    let mut next_id = 0usize;
    for step in 0..ops_per_key {
        let base_t = (step as u64) * 20;
        for k in 0..num_keys {
            let (input, output) = if step % 2 == 0 {
                (
                    KvInput::Put {
                        key: k,
                        val: (step as i32) * 1000 + k,
                    },
                    KvOutput::Ack,
                )
            } else {
                (
                    KvInput::Get { key: k },
                    KvOutput::Value(Some(((step - 1) as i32) * 1000 + k)),
                )
            };
            ops.push(HistoryOp {
                id: next_id,
                client: (k % 16) as u32,
                invoke_ns: SimTimeNs(base_t + 1),
                return_ns: Some(SimTimeNs(base_t + 15)),
                input,
                output: Some(output),
            });
            next_id += 1;
        }
    }
    let report = LinearizabilityOracle::check_with_config(
        &KvRegisterModel,
        &ops,
        LinearizabilityConfig::default(),
    );
    assert_eq!(report.partitions_checked, num_keys as usize);
    assert!(report.memo_bytes_used < 8 * 1024 * 1024);
    match report.result {
        LinearizabilityResult::Linearizable { order } => {
            assert_eq!(order.len(), ops.len());
        }
        other => panic!("expected 10k partitioned history to linearize, got {other:?}"),
    }

    // Verify structured witness on non-linearizable history.
    let bad = vec![
        HistoryOp {
            id: 10,
            client: 1,
            invoke_ns: SimTimeNs(1),
            return_ns: Some(SimTimeNs(5)),
            input: KvInput::Put { key: 7, val: 1 },
            output: Some(KvOutput::Ack),
        },
        HistoryOp {
            id: 11,
            client: 2,
            invoke_ns: SimTimeNs(10),
            return_ns: Some(SimTimeNs(15)),
            input: KvInput::Get { key: 7 },
            output: Some(KvOutput::Value(Some(999))),
        },
    ];
    let bad_rep = LinearizabilityOracle::check_with_config(
        &KvRegisterModel,
        &bad,
        LinearizabilityConfig::default(),
    );
    assert!(matches!(
        bad_rep.result,
        LinearizabilityResult::NonLinearizable { .. }
    ));
    let witness = bad_rep.witness.expect("must return LinearizabilityWitness");
    assert_eq!(witness.longest_prefix, vec![10]);
    assert_eq!(witness.blocking_op_ids, vec![11]);
}

#[test]
fn fair_recovery_liveness_oracle_checks_eventually_always_and_always_eventually() {
    // 1. EventuallyAlways (`<>[] P`): passes when stabilized within convergence bound.
    let cfg = FairRecoveryLivenessConfig::from_ms(300, 500, true);
    let mut ea = FairRecoveryLivenessOracle::new(
        LivenessProperty::EventuallyAlways {
            name: "cluster_converged".to_string(),
        },
        cfg,
    );
    assert!(ea.observe(SimTimeNs::from_ms(0), false, true).is_none());
    // Partition heals at t=1000ms.
    assert!(ea.observe(SimTimeNs::from_ms(1000), false, false).is_none());
    // Converges at t=1200ms (within 300ms) and stays true through t=1700ms.
    assert!(ea.observe(SimTimeNs::from_ms(1200), true, false).is_none());
    assert!(ea.observe(SimTimeNs::from_ms(1700), true, false).is_none());
    assert!(ea.finalize(SimTimeNs::from_ms(1700)).is_none());

    // Flickering back to false after convergence bound violates `<>[] P`.
    let v = ea
        .observe(SimTimeNs::from_ms(1800), false, false)
        .expect("flicker after stabilization must violate EventuallyAlways");
    assert_eq!(v.property, "cluster_converged");

    // 2. AlwaysEventually (`[]<> P`): fails at finalize if no progress in tail window.
    let mut ae = FairRecoveryLivenessOracle::new(
        LivenessProperty::AlwaysEventually {
            name: "commits_advance".to_string(),
        },
        FairRecoveryLivenessConfig::from_ms(200, 400, true),
    );
    assert!(ae.observe(SimTimeNs::from_ms(0), true, false).is_none());
    assert!(ae.observe(SimTimeNs::from_ms(100), false, false).is_none());
    let v_fin = ae
        .finalize(SimTimeNs::from_ms(500))
        .expect("stalled tail must violate AlwaysEventually");
    assert_eq!(v_fin.property, "commits_advance");
}

#[test]
fn porcupine_iterative_dfs_handles_deep_3000_op_single_key_history_without_stack_overflow() {
    let mut ops = Vec::with_capacity(3_000);
    for i in 0..1_500usize {
        let t0 = (i as u64) * 10;
        ops.push(HistoryOp {
            id: i * 2,
            client: 1,
            invoke_ns: SimTimeNs(t0),
            return_ns: Some(SimTimeNs(t0 + 2)),
            input: KvInput::Put {
                key: 1,
                val: i as i32,
            },
            output: Some(KvOutput::Ack),
        });
        ops.push(HistoryOp {
            id: i * 2 + 1,
            client: 2,
            invoke_ns: SimTimeNs(t0 + 3),
            return_ns: Some(SimTimeNs(t0 + 5)),
            input: KvInput::Get { key: 1 },
            output: Some(KvOutput::Value(Some(i as i32))),
        });
    }
    let res = LinearizabilityOracle::check(&KvRegisterModel, &ops, 50_000);
    match res {
        LinearizabilityResult::Linearizable { order } => assert_eq!(order.len(), 3_000),
        other => {
            panic!("expected 3000-op linearizable history without overflow, got {other:?}")
        }
    }
}

#[test]
fn elle_does_not_emit_bogus_rw_edges_on_ambiguous_non_empty_list_reads() {
    // T0 and T1 both append the same non-unique value `7` to key 1 (so `7` is ambiguous).
    // T2 reads `[7]` (non-empty!) and later writes key 2; T0 reads key 2 = None.
    // Previously, T2's ambiguous `[7]` fell through into the empty-list branch and emitted
    // bogus `T2 -rw-> T0`, falsely creating a cycle with `T0 -rw-> T2`!
    let txns = vec![
        ElleTxnOp {
            client: 0,
            invoke_ns: SimTimeNs(1),
            return_ns: Some(SimTimeNs(5)),
            status: ElleTxnStatus::Ok,
            ops: vec![
                ElleMicroOp::Append {
                    key: 1,
                    value: serde_json::json!(7),
                },
                ElleMicroOp::Read {
                    key: 2,
                    value: None,
                },
            ],
        },
        ElleTxnOp {
            client: 1,
            invoke_ns: SimTimeNs(2),
            return_ns: Some(SimTimeNs(6)),
            status: ElleTxnStatus::Ok,
            ops: vec![ElleMicroOp::Append {
                key: 1,
                value: serde_json::json!(7),
            }],
        },
        ElleTxnOp {
            client: 2,
            invoke_ns: SimTimeNs(7),
            return_ns: Some(SimTimeNs(10)),
            status: ElleTxnStatus::Ok,
            ops: vec![
                ElleMicroOp::Read {
                    key: 1,
                    value: Some(serde_json::json!([7])),
                },
                ElleMicroOp::Write {
                    key: 2,
                    value: serde_json::json!(100),
                },
            ],
        },
    ];
    let rep = check_elle_isolation(&txns);
    assert!(
        rep.is_strictly_serializable(),
        "ambiguous non-empty list read must NOT synthesize bogus empty-list rw edges: {:?}",
        rep.anomalies
    );
}

#[test]
fn elle_inspects_all_sccs_and_does_not_mask_severe_anomaly_behind_write_skew() {
    // SCC #1 (keys 1, 2): pure G2-item Write Skew between T0 and T1.
    // SCC #2 (keys 10, 11): G-SIb / G-single read skew between T2 (writes 10=1, 11=1) and T3
    // (reads 10=[1], reads 11=[]).
    let txns = vec![
        ElleTxnOp {
            client: 0,
            invoke_ns: SimTimeNs(1),
            return_ns: Some(SimTimeNs(10)),
            status: ElleTxnStatus::Ok,
            ops: vec![
                ElleMicroOp::Read {
                    key: 1,
                    value: None,
                },
                ElleMicroOp::Write {
                    key: 2,
                    value: serde_json::json!(1),
                },
            ],
        },
        ElleTxnOp {
            client: 1,
            invoke_ns: SimTimeNs(1),
            return_ns: Some(SimTimeNs(10)),
            status: ElleTxnStatus::Ok,
            ops: vec![
                ElleMicroOp::Read {
                    key: 2,
                    value: None,
                },
                ElleMicroOp::Write {
                    key: 1,
                    value: serde_json::json!(2),
                },
            ],
        },
        ElleTxnOp {
            client: 2,
            invoke_ns: SimTimeNs(1),
            return_ns: Some(SimTimeNs(10)),
            status: ElleTxnStatus::Ok,
            ops: vec![
                ElleMicroOp::Append {
                    key: 10,
                    value: serde_json::json!(1),
                },
                ElleMicroOp::Append {
                    key: 11,
                    value: serde_json::json!(2),
                },
            ],
        },
        ElleTxnOp {
            client: 3,
            invoke_ns: SimTimeNs(1),
            return_ns: Some(SimTimeNs(10)),
            status: ElleTxnStatus::Ok,
            ops: vec![
                ElleMicroOp::Read {
                    key: 10,
                    value: Some(serde_json::json!([1])),
                },
                ElleMicroOp::Read {
                    key: 11,
                    value: Some(serde_json::json!([])),
                },
            ],
        },
    ];
    let rep = check_elle_isolation(&txns);
    assert!(
        rep.anomalies
            .iter()
            .any(|a| matches!(a, IsolationAnomaly::G2ItemWriteSkew { .. })),
        "must report G2-item from SCC #1: {:?}",
        rep.anomalies
    );
    assert!(
        rep.anomalies
            .iter()
            .any(|a| matches!(a, IsolationAnomaly::GSingleReadSkew { .. })),
        "must ALSO report G-single from SCC #2 instead of stopping at first SCC: {:?}",
        rep.anomalies
    );
}

#[test]
fn elle_nonadjacent_cycle_finder_rejects_figure_eight_non_simple_walks() {
    // Construct a graph with a figure-8 walk `0 -rw-> 1 -ww-> 2 -rw-> 1 -ww-> 0` where vertex 1
    // is visited twice in different states, PLUS a genuine simple non-adjacent cycle
    // `0 -rw-> 3 -ww-> 4 -rw-> 5 -ww-> 0`. Returned cycle must be strictly simple!
    let edges = vec![
        (0, 1, EDGE_RW),
        (1, 2, EDGE_WW),
        (2, 1, EDGE_RW),
        (1, 0, EDGE_WW),
        (0, 3, EDGE_RW),
        (3, 4, EDGE_WW),
        (4, 5, EDGE_RW),
        (5, 0, EDGE_WW),
    ];
    let dsg = CompactDsg::from_raw_edges(6, edges);
    let scc = vec![0, 1, 2, 3, 4, 5];
    let cycle = find_nonadjacent_rw_cycle_in_scc(&dsg, 6, &scc).expect("must find simple cycle");
    assert_eq!(cycle.first(), cycle.last());
    let interior = &cycle[..cycle.len() - 1];
    let unique: BTreeSet<usize> = interior.iter().copied().collect();
    assert_eq!(
        unique.len(),
        interior.len(),
        "cycle must be simple (no repeated vertices), got {cycle:?}"
    );
}

#[test]
fn elle_list_append_preserves_index_alignment_and_g1b_double_write_and_inverted_ts() {
    // Double-writing the same final value in one txn is NOT a G1b intermediate read.
    let double_write = vec![
        ElleTxnOp {
            client: 0,
            invoke_ns: SimTimeNs(1),
            return_ns: Some(SimTimeNs(10)),
            status: ElleTxnStatus::Ok,
            ops: vec![
                ElleMicroOp::Write {
                    key: 1,
                    value: serde_json::json!(42),
                },
                ElleMicroOp::Write {
                    key: 1,
                    value: serde_json::json!(42),
                },
            ],
        },
        ElleTxnOp {
            client: 1,
            invoke_ns: SimTimeNs(11),
            return_ns: Some(SimTimeNs(20)),
            status: ElleTxnStatus::Ok,
            ops: vec![ElleMicroOp::Read {
                key: 1,
                value: Some(serde_json::json!(42)),
            }],
        },
    ];
    let rep_dw = check_elle_isolation(&double_write);
    assert!(
        rep_dw.anomalies.is_empty(),
        "double-writing identical final value must not emit G1b: {:?}",
        rep_dw.anomalies
    );

    // Unknown/external prefix element at index 0 must not shift index 1 left into a false G0 fracture.
    let aligned_lists = vec![
        ElleTxnOp {
            client: 0,
            invoke_ns: SimTimeNs(1),
            return_ns: Some(SimTimeNs(5)),
            status: ElleTxnStatus::Ok,
            ops: vec![ElleMicroOp::Append {
                key: 7,
                value: serde_json::json!(100),
            }],
        },
        ElleTxnOp {
            client: 1,
            invoke_ns: SimTimeNs(11),
            return_ns: Some(SimTimeNs(15)),
            status: ElleTxnStatus::Ok,
            ops: vec![ElleMicroOp::Append {
                key: 7,
                value: serde_json::json!(200),
            }],
        },
        ElleTxnOp {
            client: 2,
            invoke_ns: SimTimeNs(6),
            return_ns: Some(SimTimeNs(10)),
            status: ElleTxnStatus::Ok,
            ops: vec![ElleMicroOp::Read {
                key: 7,
                value: Some(serde_json::json!([999, 100])),
            }],
        },
        ElleTxnOp {
            client: 3,
            invoke_ns: SimTimeNs(16),
            return_ns: Some(SimTimeNs(20)),
            status: ElleTxnStatus::Ok,
            ops: vec![ElleMicroOp::Read {
                key: 7,
                value: Some(serde_json::json!([999, 100, 200])),
            }],
        },
    ];
    let rep_al = check_elle_isolation(&aligned_lists);
    assert!(
        rep_al.anomalies.is_empty(),
        "unknown prefix element must not cause false G0 fracture: {:?}",
        rep_al.anomalies
    );

    // Inverted timestamps (`return_ns < invoke_ns`) emit InvertedTimestamp warning and don't break Rt-Spine.
    let inv = vec![ElleTxnOp {
        client: 0,
        invoke_ns: SimTimeNs(100),
        return_ns: Some(SimTimeNs(50)),
        status: ElleTxnStatus::Ok,
        ops: vec![ElleMicroOp::Write {
            key: 1,
            value: serde_json::json!(1),
        }],
    }];
    let rep_inv = check_elle_isolation(&inv);
    assert!(
        rep_inv
            .warnings
            .iter()
            .any(|w| matches!(w, ElleHistoryWarning::InvertedTimestamp { txn: 0, .. })),
        "expected InvertedTimestamp warning: {:?}",
        rep_inv.warnings
    );

    // Pure StrictSerializability violation (valid under Strong SI, 2 rw edges + 1 rt edge):
    // T0 [1..10] writes x=1; T1 [2..15] reads x=None, writes y=1 (T1 -rw-> T0);
    // T2 [12..20] reads y=None (T2 -rw-> T1) and T0 -rt-> T2!
    let pure_sser = vec![
        ElleTxnOp {
            client: 0,
            invoke_ns: SimTimeNs(1),
            return_ns: Some(SimTimeNs(10)),
            status: ElleTxnStatus::Ok,
            ops: vec![ElleMicroOp::Write {
                key: 1,
                value: serde_json::json!(1),
            }],
        },
        ElleTxnOp {
            client: 1,
            invoke_ns: SimTimeNs(2),
            return_ns: Some(SimTimeNs(15)),
            status: ElleTxnStatus::Ok,
            ops: vec![
                ElleMicroOp::Read {
                    key: 1,
                    value: None,
                },
                ElleMicroOp::Write {
                    key: 2,
                    value: serde_json::json!(2),
                },
            ],
        },
        ElleTxnOp {
            client: 2,
            invoke_ns: SimTimeNs(12),
            return_ns: Some(SimTimeNs(20)),
            status: ElleTxnStatus::Ok,
            ops: vec![ElleMicroOp::Read {
                key: 2,
                value: None,
            }],
        },
    ];
    let rep_sser = check_elle_isolation(&pure_sser);
    assert!(
        rep_sser
            .anomalies
            .iter()
            .any(|a| matches!(a, IsolationAnomaly::StrictSerializability { .. })),
        "expected StrictSerializability (2 rw + rt), got {:?}",
        rep_sser.anomalies
    );
}

#[test]
fn porcupine_rejects_non_linearizable_history_with_timed_out_op() {
    // Op 0 completes Put(1, 10). Op 1 is timed-out (`return_ns: Some`, `output: None`).
    // Op 2 completes Get(1) -> 99 (impossible). Timed-out Op 1 MUST NOT decrement
    // `remaining_completed`, otherwise DFS falsely accepts after linearizing Op 0 + Op 1.
    let history = vec![
        HistoryOp {
            id: 0,
            client: 1,
            invoke_ns: SimTimeNs::from_ms(0),
            return_ns: Some(SimTimeNs::from_ms(5)),
            input: KvInput::Put { key: 1, val: 10 },
            output: Some(KvOutput::Ack),
        },
        HistoryOp {
            id: 1,
            client: 2,
            invoke_ns: SimTimeNs::from_ms(6),
            return_ns: Some(SimTimeNs::from_ms(10)),
            input: KvInput::Put { key: 1, val: 20 },
            output: None,
        },
        HistoryOp {
            id: 2,
            client: 3,
            invoke_ns: SimTimeNs::from_ms(15),
            return_ns: Some(SimTimeNs::from_ms(20)),
            input: KvInput::Get { key: 1 },
            output: Some(KvOutput::Value(Some(99))),
        },
    ];
    let res = LinearizabilityOracle::check(&KvRegisterModel, &history, 10_000);
    assert!(
        matches!(res, LinearizabilityResult::NonLinearizable { .. }),
        "non-linearizable history with timed-out op must be rejected, got {res:?}"
    );
}

#[test]
fn elle_separates_adya_si_from_strong_si_and_strict_serializability() {
    // T0 [1..10] w(x, 1); T1 [20..30] r(x, None):
    // Valid under Adya SI and Serializable (T1 ordered before T0), invalid under Strong SI
    // and Strict Serializability (T0 -rt-> T1 -rw-> T0).
    let hist = vec![
        ElleTxnOp {
            client: 0,
            invoke_ns: SimTimeNs(1),
            return_ns: Some(SimTimeNs(10)),
            status: ElleTxnStatus::Ok,
            ops: vec![ElleMicroOp::Write {
                key: 1,
                value: serde_json::json!(1),
            }],
        },
        ElleTxnOp {
            client: 1,
            invoke_ns: SimTimeNs(20),
            return_ns: Some(SimTimeNs(30)),
            status: ElleTxnStatus::Ok,
            ops: vec![ElleMicroOp::Read {
                key: 1,
                value: None,
            }],
        },
    ];
    let rep = check_elle_isolation(&hist);
    assert!(
        rep.is_snapshot_isolated(),
        "stale rt read must pass Adya SI: {:?}",
        rep.anomalies
    );
    assert!(
        rep.is_serializable(),
        "stale rt read must pass Serializability: {:?}",
        rep.anomalies
    );
    assert!(
        !rep.anomalies.iter().any(|a| matches!(
            a,
            IsolationAnomaly::GSIaInterference { .. } | IsolationAnomaly::GSIbMissedVersion { .. }
        )),
        "must not emit Adya GSIa/GSIb for real-time edge: {:?}",
        rep.anomalies
    );
    assert!(
        !rep.is_strong_snapshot_isolated(),
        "stale rt read must fail Strong SI"
    );
    assert!(
        !rep.is_strictly_serializable(),
        "stale rt read must fail Strict Serializability"
    );
    assert!(
        rep.anomalies
            .iter()
            .any(|a| matches!(a, IsolationAnomaly::StrongSiViolation { .. })),
        "expected StrongSiViolation, got {:?}",
        rep.anomalies
    );
}

#[test]
fn elle_nonadjacent_dfs_does_not_prune_disjoint_alternate_prefix() {
    // Shorter prefix from start=0 reaches (3, last_rw=1) via vertex 2:
    //   0 -rw-> 1 -wr-> 2 -rw-> 3
    // Only valid return from (3, 1) to 0 uses vertex 2:
    //   3 -wr-> 4 -rw-> 2 -wr-> 0
    // Prefix 1 conflicts on vertex 2, so the old BFS permanently stamped (3, 1) and pruned
    // the valid disjoint alternate prefix:
    //   0 -rw-> 5 -wr-> 6 -wr-> 7 -rw-> 3 -wr-> 4 -rw-> 2 -wr-> 0.
    // We restrict `scc_nodes` to start from 0 first and verify the simple G-nonadjacent cycle
    // `[0, 5, 6, 7, 3, 4, 2, 0]` is found without false negatives.
    let edges = vec![
        (0, 1, EDGE_RW),
        (1, 2, EDGE_WR),
        (2, 3, EDGE_RW),
        (3, 4, EDGE_WR),
        (4, 2, EDGE_RW),
        (2, 0, EDGE_WR),
        (0, 5, EDGE_RW),
        (5, 6, EDGE_WR),
        (6, 7, EDGE_WR),
        (7, 3, EDGE_RW),
    ];
    let dsg = CompactDsg::from_raw_edges(8, edges);
    // Put 0 first; only 0, 2, 4, 7 have outgoing rw edges. Also verify directly from start=0
    // by ensuring every cycle found is simple and non-adjacent with >= 2 rw edges.
    let scc = vec![0, 1, 2, 3, 4, 5, 6, 7];
    let cycle = find_nonadjacent_rw_cycle_in_scc(&dsg, 8, &scc)
        .expect("must find valid G-nonadjacent cycle via disjoint alternate prefix");
    assert_eq!(cycle.first(), cycle.last());
    let interior = &cycle[..cycle.len() - 1];
    let unique: BTreeSet<usize> = interior.iter().copied().collect();
    assert_eq!(
        unique.len(),
        interior.len(),
        "cycle must be simple: {cycle:?}"
    );
    assert!(
        cycle.len() >= 5,
        "expected nontrivial simple G-nonadjacent cycle, got {cycle:?}"
    );
}

#[test]
fn elle_explained_does_not_hide_orthogonal_anomaly_in_rt_merged_scc() {
    // SCC 1 (G2-item write skew at [1..10]):
    //   T0 [1..10]: r(1, None), w(2, 10), w(4, 40)
    //   T1 [2..11]: r(2, None), w(1, 11)
    // Orthogonal Strong SI violation at [20..35]:
    //   T2 [20..25]: w(3, 30)
    //   T3 [30..35]: r(3, None), r(4, None)
    // Because T0 -rt-> T2 and T3 -rw(k4)-> T0, all 4 txns merge into a single `rt` SCC!
    // Explaining {T0, T1} for G2ItemWriteSkew MUST NOT hide {T2, T3}'s StrongSiViolation.
    let txns = vec![
        ElleTxnOp {
            client: 0,
            invoke_ns: SimTimeNs(1),
            return_ns: Some(SimTimeNs(10)),
            status: ElleTxnStatus::Ok,
            ops: vec![
                ElleMicroOp::Read {
                    key: 1,
                    value: None,
                },
                ElleMicroOp::Write {
                    key: 2,
                    value: serde_json::json!(10),
                },
                ElleMicroOp::Write {
                    key: 4,
                    value: serde_json::json!(40),
                },
            ],
        },
        ElleTxnOp {
            client: 1,
            invoke_ns: SimTimeNs(2),
            return_ns: Some(SimTimeNs(11)),
            status: ElleTxnStatus::Ok,
            ops: vec![
                ElleMicroOp::Read {
                    key: 2,
                    value: None,
                },
                ElleMicroOp::Write {
                    key: 1,
                    value: serde_json::json!(11),
                },
            ],
        },
        ElleTxnOp {
            client: 2,
            invoke_ns: SimTimeNs(20),
            return_ns: Some(SimTimeNs(25)),
            status: ElleTxnStatus::Ok,
            ops: vec![ElleMicroOp::Write {
                key: 3,
                value: serde_json::json!(30),
            }],
        },
        ElleTxnOp {
            client: 3,
            invoke_ns: SimTimeNs(30),
            return_ns: Some(SimTimeNs(35)),
            status: ElleTxnStatus::Ok,
            ops: vec![
                ElleMicroOp::Read {
                    key: 3,
                    value: None,
                },
                ElleMicroOp::Read {
                    key: 4,
                    value: None,
                },
            ],
        },
    ];
    let rep = check_elle_isolation(&txns);
    assert!(
        rep.anomalies
            .iter()
            .any(|a| matches!(a, IsolationAnomaly::G2ItemWriteSkew { .. })),
        "expected G2ItemWriteSkew on {{T0, T1}}, got {:?}",
        rep.anomalies
    );
    assert!(
        rep.anomalies
            .iter()
            .any(|a| matches!(a, IsolationAnomaly::StrongSiViolation { .. })),
        "orthogonal StrongSiViolation on {{T2, T3}} must not be hidden by rt-merged SCC: {:?}",
        rep.anomalies
    );
}

#[test]
fn porcupine_memo_budget_accounts_for_model_heap_bytes() {
    // Custom unpartitioned multi-key wrapper around KvRegisterModel so a single partition
    // grows a BTreeMap<i32, i32> with multiple keys and exercises `state_heap_bytes`.
    struct UnpartitionedKvModel;
    impl LinearizabilityModel for UnpartitionedKvModel {
        type State = BTreeMap<i32, i32>;
        type Input = KvInput;
        type Output = KvOutput;

        fn init(&self) -> Self::State {
            KvRegisterModel.init()
        }

        fn step(
            &self,
            state: &Self::State,
            input: &KvInput,
            output: &KvOutput,
        ) -> Option<Self::State> {
            KvRegisterModel.step(state, input, output)
        }

        fn state_heap_bytes(&self, state: &Self::State) -> usize {
            KvRegisterModel.state_heap_bytes(state)
        }
    }

    // 10 concurrent Put operations on 10 distinct keys -> BTreeMap grows to 10 entries
    // (480 heap bytes per full state), plus stack/overhead.
    let ops: Vec<HistoryOp<KvInput, KvOutput>> = (0..10)
        .map(|k| HistoryOp {
            id: k as usize,
            client: k as u32,
            invoke_ns: SimTimeNs(1),
            return_ns: Some(SimTimeNs(100)),
            input: KvInput::Put { key: k, val: k },
            output: Some(KvOutput::Ack),
        })
        .collect();

    // With generous budget, linearizes and reports heap-inclusive memo_bytes_used.
    let full = LinearizabilityOracle::check_with_config(
        &UnpartitionedKvModel,
        &ops,
        LinearizabilityConfig {
            max_states: 100_000,
            max_memo_bytes: 1024 * 1024,
        },
    );
    assert!(matches!(
        full.result,
        LinearizabilityResult::Linearizable { .. }
    ));
    // Stack-only estimate for 10 visited states would be 10 * (8 + 24 + 64) = 960 bytes;
    // heap accounting adds (0 + 1 + ... + 9) * 48 = 2160 bytes (total >= 3000 bytes).
    assert!(
        full.memo_bytes_used >= 2_500,
        "memo_bytes_used must include BTreeMap heap bytes, got {}",
        full.memo_bytes_used
    );

    // Tight byte budget (1500 bytes) would have been bypassed by stack-only accounting (960B),
    // but now triggers Unknown budget exhaustion before exceeding 1500 bytes.
    let capped = LinearizabilityOracle::check_with_config(
        &UnpartitionedKvModel,
        &ops,
        LinearizabilityConfig {
            max_states: 100_000,
            max_memo_bytes: 1_500,
        },
    );
    assert!(
        matches!(capped.result, LinearizabilityResult::Unknown { .. }),
        "expected Unknown when heap-inclusive memo budget is exceeded, got {:?}",
        capped.result
    );
    assert!(
        capped.memo_bytes_used <= 1_500,
        "memo_bytes_used ({}) must not exceed max_memo_bytes (1500)",
        capped.memo_bytes_used
    );
}

#[test]
fn porcupine_partitions_checked_stops_counting_on_early_abort() {
    // 3 disjoint keys: key 1 is linearizable, key 2 is non-linearizable, key 3 is linearizable.
    // Partitioning orders by earliest op index -> key 1 (checked #1), key 2 (checked #2, fails),
    // key 3 (never checked). `partitions_checked` must be 2, not 3.
    let ops = vec![
        HistoryOp {
            id: 0,
            client: 1,
            invoke_ns: SimTimeNs(1),
            return_ns: Some(SimTimeNs(5)),
            input: KvInput::Put { key: 1, val: 10 },
            output: Some(KvOutput::Ack),
        },
        HistoryOp {
            id: 1,
            client: 1,
            invoke_ns: SimTimeNs(10),
            return_ns: Some(SimTimeNs(15)),
            input: KvInput::Get { key: 1 },
            output: Some(KvOutput::Value(Some(10))),
        },
        HistoryOp {
            id: 2,
            client: 2,
            invoke_ns: SimTimeNs(1),
            return_ns: Some(SimTimeNs(5)),
            input: KvInput::Put { key: 2, val: 20 },
            output: Some(KvOutput::Ack),
        },
        HistoryOp {
            id: 3,
            client: 2,
            invoke_ns: SimTimeNs(10),
            return_ns: Some(SimTimeNs(15)),
            input: KvInput::Get { key: 2 },
            output: Some(KvOutput::Value(Some(999))),
        },
        HistoryOp {
            id: 4,
            client: 3,
            invoke_ns: SimTimeNs(1),
            return_ns: Some(SimTimeNs(5)),
            input: KvInput::Put { key: 3, val: 30 },
            output: Some(KvOutput::Ack),
        },
    ];
    let rep = LinearizabilityOracle::check_with_config(
        &KvRegisterModel,
        &ops,
        LinearizabilityConfig::default(),
    );
    assert!(matches!(
        rep.result,
        LinearizabilityResult::NonLinearizable { .. }
    ));
    assert_eq!(
        rep.partitions_checked, 2,
        "partitions_checked must reflect only partitions actually checked before abort"
    );
}

#[test]
fn elle_strong_si_catches_nonadjacent_rw_realtime_cycle_while_allowing_adjacent_rw_rt() {
    // G-nonadjacent-realtime cycle: T0 -rw(x)-> T1 -rt-> T2 -rw(y)-> T3 -wr(z)-> T0.
    // Acyclic without `rt` (Serializable + Adya SI), has no 0-rw or 1-rw `rt` cycle,
    // but violates Strong Snapshot Isolation because the two `rw` edges are non-adjacent.
    let nonadj_rt = vec![
        ElleTxnOp {
            client: 0,
            invoke_ns: SimTimeNs(1),
            return_ns: Some(SimTimeNs(25)),
            status: ElleTxnStatus::Ok,
            ops: vec![
                ElleMicroOp::Read {
                    key: 3,
                    value: Some(serde_json::json!(30)),
                },
                ElleMicroOp::Read {
                    key: 1,
                    value: None,
                },
            ],
        },
        ElleTxnOp {
            client: 1,
            invoke_ns: SimTimeNs(2),
            return_ns: Some(SimTimeNs(10)),
            status: ElleTxnStatus::Ok,
            ops: vec![ElleMicroOp::Write {
                key: 1,
                value: serde_json::json!(10),
            }],
        },
        ElleTxnOp {
            client: 2,
            invoke_ns: SimTimeNs(15),
            return_ns: Some(SimTimeNs(30)),
            status: ElleTxnStatus::Ok,
            ops: vec![ElleMicroOp::Read {
                key: 2,
                value: None,
            }],
        },
        ElleTxnOp {
            client: 3,
            invoke_ns: SimTimeNs(5),
            return_ns: Some(SimTimeNs(28)),
            status: ElleTxnStatus::Ok,
            ops: vec![
                ElleMicroOp::Write {
                    key: 2,
                    value: serde_json::json!(20),
                },
                ElleMicroOp::Write {
                    key: 3,
                    value: serde_json::json!(30),
                },
            ],
        },
    ];
    let rep = check_elle_isolation(&nonadj_rt);
    assert!(
        rep.is_snapshot_isolated(),
        "non-adjacent rw+rt cycle is valid Adya SI: {:?}",
        rep.anomalies
    );
    assert!(
        rep.is_serializable(),
        "non-adjacent rw+rt cycle is Serializable: {:?}",
        rep.anomalies
    );
    assert!(
        !rep.is_strong_snapshot_isolated(),
        "non-adjacent rw+rt cycle MUST violate Strong SI: {:?}",
        rep.anomalies
    );
    assert!(
        !rep.is_strictly_serializable(),
        "non-adjacent rw+rt cycle must violate Strict Serializability"
    );
    assert!(
        rep.anomalies
            .iter()
            .any(|a| matches!(a, IsolationAnomaly::StrongSiViolation { .. })),
        "expected StrongSiViolation for G-nonadjacent-realtime, got {:?}",
        rep.anomalies
    );
}

#[test]
fn elle_catches_stale_read_after_blind_overwrite_without_false_positives() {
    // Stale read after sequential blind overwrite:
    //   T0 [1..10]: w(k=1, 1)
    //   T1 [20..30]: w(k=1, 2) (blind overwrite, no prior read of k=1)
    //   T2 [40..50]: r(k=1, 1) (stale read of T0 after T1 committed)
    let stale = vec![
        ElleTxnOp {
            client: 0,
            invoke_ns: SimTimeNs(1),
            return_ns: Some(SimTimeNs(10)),
            status: ElleTxnStatus::Ok,
            ops: vec![ElleMicroOp::Write {
                key: 1,
                value: serde_json::json!(1),
            }],
        },
        ElleTxnOp {
            client: 1,
            invoke_ns: SimTimeNs(20),
            return_ns: Some(SimTimeNs(30)),
            status: ElleTxnStatus::Ok,
            ops: vec![ElleMicroOp::Write {
                key: 1,
                value: serde_json::json!(2),
            }],
        },
        ElleTxnOp {
            client: 2,
            invoke_ns: SimTimeNs(40),
            return_ns: Some(SimTimeNs(50)),
            status: ElleTxnStatus::Ok,
            ops: vec![ElleMicroOp::Read {
                key: 1,
                value: Some(serde_json::json!(1)),
            }],
        },
    ];
    let rep = check_elle_isolation(&stale);
    assert!(
        rep.is_serializable(),
        "non-strict serializability allows T1 -> T0 -> T2: {:?}",
        rep.anomalies
    );
    assert!(
        !rep.is_strong_snapshot_isolated() && !rep.is_strictly_serializable(),
        "stale read after blind overwrite must fail Strong SI / Strict Serializability: {:?}",
        rep.anomalies
    );

    // Concurrent blind overwrites (T0 [1..50], T1 [10..40]) followed by T2 [60..70] r(1)
    // are valid Strict Serializability (T1 -> T0 -> T2) and must NOT trigger false positives.
    let valid_concurrent = vec![
        ElleTxnOp {
            client: 0,
            invoke_ns: SimTimeNs(1),
            return_ns: Some(SimTimeNs(50)),
            status: ElleTxnStatus::Ok,
            ops: vec![ElleMicroOp::Write {
                key: 1,
                value: serde_json::json!(1),
            }],
        },
        ElleTxnOp {
            client: 1,
            invoke_ns: SimTimeNs(10),
            return_ns: Some(SimTimeNs(40)),
            status: ElleTxnStatus::Ok,
            ops: vec![ElleMicroOp::Write {
                key: 1,
                value: serde_json::json!(2),
            }],
        },
        ElleTxnOp {
            client: 2,
            invoke_ns: SimTimeNs(60),
            return_ns: Some(SimTimeNs(70)),
            status: ElleTxnStatus::Ok,
            ops: vec![ElleMicroOp::Read {
                key: 1,
                value: Some(serde_json::json!(1)),
            }],
        },
    ];
    let ok_rep = check_elle_isolation(&valid_concurrent);
    assert!(
        ok_rep.is_strictly_serializable(),
        "concurrent blind overwrites must not produce false positives: {:?}",
        ok_rep.anomalies
    );
}

#[test]
fn elle_catches_blind_overwrite_rw_via_in_txn_sequential_read_order() {
    // T0: w(1, 10)
    // T1: w(1, 20), r(2, None) (blind overwrite of key 1)
    // T2: r(1, 10), r(1, 20)   (observes T0 -ww-> T1 on key 1)
    // T3: r(1, 10), w(2, 99)   (T3 -rw(1)-> T1 and T1 -rw(2)-> T3 => G2-item write skew!)
    let txns = vec![
        ElleTxnOp {
            client: 0,
            invoke_ns: SimTimeNs(1),
            return_ns: Some(SimTimeNs(10)),
            status: ElleTxnStatus::Ok,
            ops: vec![ElleMicroOp::Write {
                key: 1,
                value: serde_json::json!(10),
            }],
        },
        ElleTxnOp {
            client: 1,
            invoke_ns: SimTimeNs(2),
            return_ns: Some(SimTimeNs(12)),
            status: ElleTxnStatus::Ok,
            ops: vec![
                ElleMicroOp::Write {
                    key: 1,
                    value: serde_json::json!(20),
                },
                ElleMicroOp::Read {
                    key: 2,
                    value: None,
                },
            ],
        },
        ElleTxnOp {
            client: 2,
            invoke_ns: SimTimeNs(3),
            return_ns: Some(SimTimeNs(14)),
            status: ElleTxnStatus::Ok,
            ops: vec![
                ElleMicroOp::Read {
                    key: 1,
                    value: Some(serde_json::json!(10)),
                },
                ElleMicroOp::Read {
                    key: 1,
                    value: Some(serde_json::json!(20)),
                },
            ],
        },
        ElleTxnOp {
            client: 3,
            invoke_ns: SimTimeNs(4),
            return_ns: Some(SimTimeNs(16)),
            status: ElleTxnStatus::Ok,
            ops: vec![
                ElleMicroOp::Read {
                    key: 1,
                    value: Some(serde_json::json!(10)),
                },
                ElleMicroOp::Write {
                    key: 2,
                    value: serde_json::json!(99),
                },
            ],
        },
    ];
    let rep = check_elle_isolation(&txns);
    assert!(
        !rep.is_serializable(),
        "in-txn sequential read order must derive rw for blind overwrite: {:?}",
        rep.anomalies
    );
}

#[test]
fn elle_shared_vertex_g0_does_not_mask_orthogonal_g2_write_skew() {
    // G0 dirty-write cycle on list keys 1 & 2 between T0 and T1:
    //   T0 appends 1 to k1, 1 to k2; T1 appends 2 to k1, 2 to k2.
    //   T3 observes k1=[1,2] (T0 -ww-> T1) and k2=[2,1] (T1 -ww-> T0).
    // Orthogonal G2-item write skew sharing vertex T1 with T2 on keys 3 & 4:
    //   T1 reads k3=None, writes k4=40; T2 reads k4=None, writes k3=30.
    let txns = vec![
        ElleTxnOp {
            client: 0,
            invoke_ns: SimTimeNs(1),
            return_ns: Some(SimTimeNs(10)),
            status: ElleTxnStatus::Ok,
            ops: vec![
                ElleMicroOp::Append {
                    key: 1,
                    value: serde_json::json!(1),
                },
                ElleMicroOp::Append {
                    key: 2,
                    value: serde_json::json!(1),
                },
            ],
        },
        ElleTxnOp {
            client: 1,
            invoke_ns: SimTimeNs(2),
            return_ns: Some(SimTimeNs(11)),
            status: ElleTxnStatus::Ok,
            ops: vec![
                ElleMicroOp::Append {
                    key: 1,
                    value: serde_json::json!(2),
                },
                ElleMicroOp::Append {
                    key: 2,
                    value: serde_json::json!(2),
                },
                ElleMicroOp::Read {
                    key: 3,
                    value: None,
                },
                ElleMicroOp::Write {
                    key: 4,
                    value: serde_json::json!(40),
                },
            ],
        },
        ElleTxnOp {
            client: 2,
            invoke_ns: SimTimeNs(3),
            return_ns: Some(SimTimeNs(12)),
            status: ElleTxnStatus::Ok,
            ops: vec![
                ElleMicroOp::Read {
                    key: 4,
                    value: None,
                },
                ElleMicroOp::Write {
                    key: 3,
                    value: serde_json::json!(30),
                },
            ],
        },
        ElleTxnOp {
            client: 3,
            invoke_ns: SimTimeNs(20),
            return_ns: Some(SimTimeNs(30)),
            status: ElleTxnStatus::Ok,
            ops: vec![
                ElleMicroOp::Read {
                    key: 1,
                    value: Some(serde_json::json!([1, 2])),
                },
                ElleMicroOp::Read {
                    key: 2,
                    value: Some(serde_json::json!([2, 1])),
                },
            ],
        },
    ];
    let rep = check_elle_isolation(&txns);
    assert!(
        rep.anomalies
            .iter()
            .any(|a| matches!(a, IsolationAnomaly::G0DirtyWrite { .. })),
        "expected G0DirtyWrite, got {:?}",
        rep.anomalies
    );
    assert!(
        rep.anomalies.iter().any(|a| matches!(
            a,
            IsolationAnomaly::G2ItemWriteSkew { .. } | IsolationAnomaly::GSingleReadSkew { .. }
        )),
        "G0DirtyWrite on shared vertex T1 must not mask orthogonal write skew: {:?}",
        rep.anomalies
    );
}

#[test]
fn elle_non_repeatable_read_never_fabricates_g0_dirty_write() {
    // Lagging-replica non-repeatable read: T0 writes k=1, T1 writes k=2,
    // T2 reads k=2 then k=1, T3 reads k=1 then k=2. Must report G-single (read skew),
    // NEVER G0DirtyWrite or G1cCircularInfoFlow.
    let txns = vec![
        ElleTxnOp {
            client: 0,
            invoke_ns: SimTimeNs(1),
            return_ns: Some(SimTimeNs(10)),
            status: ElleTxnStatus::Ok,
            ops: vec![ElleMicroOp::Write {
                key: 1,
                value: serde_json::json!(1),
            }],
        },
        ElleTxnOp {
            client: 1,
            invoke_ns: SimTimeNs(2),
            return_ns: Some(SimTimeNs(11)),
            status: ElleTxnStatus::Ok,
            ops: vec![ElleMicroOp::Write {
                key: 1,
                value: serde_json::json!(2),
            }],
        },
        ElleTxnOp {
            client: 2,
            invoke_ns: SimTimeNs(3),
            return_ns: Some(SimTimeNs(12)),
            status: ElleTxnStatus::Ok,
            ops: vec![
                ElleMicroOp::Read {
                    key: 1,
                    value: Some(serde_json::json!(2)),
                },
                ElleMicroOp::Read {
                    key: 1,
                    value: Some(serde_json::json!(1)),
                },
            ],
        },
        ElleTxnOp {
            client: 3,
            invoke_ns: SimTimeNs(4),
            return_ns: Some(SimTimeNs(13)),
            status: ElleTxnStatus::Ok,
            ops: vec![
                ElleMicroOp::Read {
                    key: 1,
                    value: Some(serde_json::json!(1)),
                },
                ElleMicroOp::Read {
                    key: 1,
                    value: Some(serde_json::json!(2)),
                },
            ],
        },
    ];
    let rep = check_elle_isolation(&txns);
    assert!(
        !rep.anomalies.iter().any(|a| matches!(
            a,
            IsolationAnomaly::G0DirtyWrite { .. } | IsolationAnomaly::G1cCircularInfoFlow { .. }
        )),
        "non-repeatable read must not fabricate G0/G1c: {:?}",
        rep.anomalies
    );
    assert!(
        rep.anomalies
            .iter()
            .any(|a| matches!(a, IsolationAnomaly::GSingleReadSkew { .. })),
        "expected GSingleReadSkew for non-repeatable read, got {:?}",
        rep.anomalies
    );
}

#[test]
fn elle_shorter_0rw_rt_cycle_does_not_hide_strict_serializability_cycle() {
    // Synthetic DSG SCC containing both a 2-node 0-rw `rt` cycle (0 -wr-> 1 -rt-> 0)
    // and a 3-node 2-adjacent-rw `rt` cycle (0 -rw-> 2 -rw-> 3 -rt-> 0).
    let edges = vec![
        (0, 1, EDGE_WR),
        (1, 0, EDGE_RT),
        (0, 2, EDGE_RW),
        (2, 3, EDGE_RW),
        (3, 0, EDGE_RT),
    ];
    let dsg = CompactDsg::from_raw_edges(4, edges);
    let scc = vec![0, 1, 2, 3];
    let sser_mask = EDGE_WW | EDGE_WR | EDGE_RW | EDGE_RT | EDGE_RT_RW;
    let cycle = find_shortest_rw_and_rt_cycle_in_scc(&dsg, 4, &scc, sser_mask)
        .expect("must find 2-adjacent-rw + rt cycle despite shorter 0-rw rt cycle");
    assert_eq!(cycle.first(), cycle.last());
    assert!(cycle.contains(&2) && cycle.contains(&3), "got {cycle:?}");
}

#[test]
fn elle_product_state_recovers_shadowed_simple_cycle_and_rt_rw_scales_linearly() {
    let edges = vec![
        (0, 1, EDGE_RW),
        (0, 2, EDGE_RW),
        (0, 3, EDGE_RT),
        (1, 0, EDGE_WR),
        (1, 3, EDGE_WR),
        (2, 3, EDGE_RT),
        (3, 1, EDGE_RT),
    ];
    let dsg = CompactDsg::from_raw_edges(4, edges);
    let scc = vec![0, 1, 2, 3];
    let sser_mask = EDGE_WW | EDGE_WR | EDGE_RW | EDGE_RT | EDGE_RT_RW;
    let single = find_single_rw_cycle_in_scc(&dsg, 4, &scc, sser_mask, true)
        .expect("single-rw+rt fallback must recover shadowed simple cycle [0,2,3,1,0]");
    assert_eq!(single.0, vec![0, 2, 3, 1, 0]);
    let sser = find_shortest_rw_and_rt_cycle_in_scc(&dsg, 4, &scc, sser_mask)
        .expect("rw+rt fallback must recover shadowed simple cycle [0,2,3,1,0]");
    assert_eq!(sser, vec![0, 2, 3, 1, 0]);

    let mut txns = Vec::with_capacity(2_000);
    for i in 0..1_000u64 {
        let base = i * 20;
        txns.push(ElleTxnOp {
            client: 0,
            invoke_ns: SimTimeNs(base),
            return_ns: Some(SimTimeNs(base + 5)),
            status: ElleTxnStatus::Ok,
            ops: vec![ElleMicroOp::Write {
                key: 7,
                value: serde_json::json!(i as i64 + 1),
            }],
        });
        txns.push(ElleTxnOp {
            client: 1,
            invoke_ns: SimTimeNs(base + 6),
            return_ns: Some(SimTimeNs(base + 10)),
            status: ElleTxnStatus::Ok,
            ops: vec![ElleMicroOp::Read {
                key: 7,
                value: Some(serde_json::json!(i as i64 + 1)),
            }],
        });
    }
    let rep = check_elle_isolation(&txns);
    assert!(
        rep.is_serializable(),
        "sequential history must pass: {:?}",
        rep.anomalies
    );
    assert!(
        rep.dsg_edges < 20_000,
        "compact suffix chain must avoid quadratic EDGE_RT_RW blowup; got {} edges",
        rep.dsg_edges
    );
}

#[test]
fn e1_dead_stamp_keyed_by_rw_count_catches_nonadjacent_cycle_after_1rw_prefix() {
    let dsg = CompactDsg::from_raw_edges(
        5,
        vec![
            (0, 1, EDGE_RW),
            (1, 2, EDGE_WW),
            (2, 0, EDGE_WW),
            (1, 3, EDGE_WW),
            (3, 4, EDGE_RW),
            (4, 2, EDGE_WW),
        ],
    );
    let scc = vec![0, 1, 2, 3, 4];
    let cyc = find_nonadjacent_rw_cycle_in_scc(&dsg, 5, &scc);
    assert!(
        cyc.is_some(),
        "E1: dead_stamp must not prune valid rw_count >= 2 path after rw_count == 1 failure"
    );
}

#[test]
fn e2_multi_anomaly_scc_reports_both_g_single_and_g2_item() {
    let txns = vec![
        ElleTxnOp {
            client: 0,
            invoke_ns: SimTimeNs(10),
            return_ns: Some(SimTimeNs(20)),
            status: ElleTxnStatus::Ok,
            ops: vec![
                ElleMicroOp::Read {
                    key: 1,
                    value: Some(serde_json::json!(1)),
                },
                ElleMicroOp::Read {
                    key: 2,
                    value: None,
                },
            ],
        },
        ElleTxnOp {
            client: 1,
            invoke_ns: SimTimeNs(10),
            return_ns: Some(SimTimeNs(20)),
            status: ElleTxnStatus::Ok,
            ops: vec![
                ElleMicroOp::Write {
                    key: 1,
                    value: serde_json::json!(1),
                },
                ElleMicroOp::Write {
                    key: 2,
                    value: serde_json::json!(1),
                },
                ElleMicroOp::Read {
                    key: 3,
                    value: None,
                },
            ],
        },
        ElleTxnOp {
            client: 2,
            invoke_ns: SimTimeNs(10),
            return_ns: Some(SimTimeNs(20)),
            status: ElleTxnStatus::Ok,
            ops: vec![
                ElleMicroOp::Write {
                    key: 3,
                    value: serde_json::json!(1),
                },
                ElleMicroOp::Read {
                    key: 2,
                    value: None,
                },
            ],
        },
    ];
    let rep = check_elle_isolation(&txns);
    let has_g_single = rep
        .anomalies
        .iter()
        .any(|a| matches!(a, IsolationAnomaly::GSingleReadSkew { .. }));
    let has_g2 = rep
        .anomalies
        .iter()
        .any(|a| matches!(a, IsolationAnomaly::G2ItemWriteSkew { .. }));
    assert!(has_g_single, "expected G-single in {:?}", rep.anomalies);
    assert!(
        has_g2,
        "expected G2-item not masked by G-single in {:?}",
        rep.anomalies
    );
}

#[test]
fn e3_fair_recovery_liveness_verdict_distinguishes_inconclusive_from_satisfied() {
    let cfg = FairRecoveryLivenessConfig {
        convergence_bound_ns: 100,
        healing_tail_ns: 500,
        pause_during_active_faults: true,
    };
    let mut oracle = FairRecoveryLivenessOracle::new(
        LivenessProperty::EventuallyAlways {
            name: "leader".into(),
        },
        cfg,
    );
    assert!(oracle.observe(SimTimeNs(0), true, false).is_none());
    assert_eq!(
        oracle.finalize_verdict(SimTimeNs(200)),
        LivenessVerdict::Inconclusive {
            healthy_observed_ns: 200,
            required_ns: 500,
        }
    );
    assert!(oracle.finalize(SimTimeNs(200)).is_none());

    assert!(oracle.observe(SimTimeNs(600), true, false).is_none());
    assert_eq!(
        oracle.finalize_verdict(SimTimeNs(600)),
        LivenessVerdict::Satisfied
    );
}

//! Интеграционные тесты OS-стороны AWG (specs/awg-tunnels, design D2/D4/D5):
//! последовательности команд apply/release, идемпотентность, откат при сбое,
//! политика fwmark выходов и текст nft-правил входа. Раннер — mock: реальные
//! интерфейсы не создаются (macOS не создаёт TUN), команды только записываются.

use std::cell::{Cell, RefCell};
use std::collections::HashSet;
use std::path::Path;

use vpn_chain::awg_apply::{
    apply_awg, entrance_nft_rules, release_awg, AwgApplyError, CommandOutput, CommandRunner,
};
use vpn_chain::parsers::parse_awg_conf;
use vpn_chain::state::{
    AwgInbound, DefaultRoute, Entrance, Exit, ForceMode, Panel, Probes, RealityInbound,
    RealityPath, State, StateError, User,
};

const AWG_CONF: &str = include_str!("fixtures/awg.conf");

fn sample_state() -> State {
    State {
        entrance: Entrance {
            domain: "vpn.example.org".to_string(),
            reality: RealityInbound {
                private_key: "entrance-reality-key".to_string(),
                short_ids: vec![String::new()],
                dest: "127.0.0.1:8443".to_string(),
            },
            awg: Some(AwgInbound {
                private_key: "entrance-awg-private-key".to_string(),
                listen_port: 443,
                subnet: "10.9.0.0/24".parse().unwrap(),
                mtu: 1280,
                obfuscation: Default::default(),
            }),
            ru_egress_ip: None,
        },
        users: vec![User {
            id: 1,
            name: "alice".to_string(),
            reality_uuid: "11111111-1111-1111-1111-111111111111".to_string(),
            awg_public_key: "alice-awg-public-key".to_string(),
            awg_address: "10.9.0.2".parse().unwrap(),
            enabled: true,
            sub_token: None,
            awg_client_private_key: None,
        }],
        exits: vec![
            Exit {
                name: "se".to_string(),
                fwmark: 0x100,
                force: ForceMode::Awg,
                reality: None,
                xhttp: None,
                awg: Some(parse_awg_conf(AWG_CONF).unwrap()),
                path_order: None,
            },
            // Выход только с Reality: интерфейса и маршрутизации не требует.
            Exit {
                name: "fi".to_string(),
                fwmark: 0x101,
                force: ForceMode::Reality,
                reality: Some(RealityPath {
                    address: "fi.example.net".to_string(),
                    port: 443,
                    uuid: "22222222-2222-2222-2222-222222222222".to_string(),
                    server_name: "www.example.com".to_string(),
                    public_key: "reality-public-key".to_string(),
                    short_id: String::new(),
                    fingerprint: "chrome".to_string(),
                    flow: None,
                }),
                xhttp: None,
                awg: None,
                path_order: None,
            },
        ],
        pins: vec![],
        custom_direct: vec![],
        custom_blocked: vec![],
        probes: Probes {
            interval: "30s".to_string(),
            sampling: 3,
            timeout: "10s".to_string(),
        },
        default_route: DefaultRoute::Balancer,
        panel: Panel::default(),
    }
}

/// Записанная команда: программа, аргументы и режим (run/spawn).
#[derive(Clone)]
struct RecordedCall {
    program: String,
    args: Vec<String>,
    spawned: bool,
}

/// Mock-раннер с моделью ОС: интерфейсы (`ip link show/del`, spawn
/// amneziawg-go), ip rule (add/del с реальным «File exists»), наличие
/// nft-таблицы. Содержимое временных файлов setconf/nft захватывается в
/// момент вызова — движок удаляет файлы сразу после команды.
#[derive(Default)]
struct MockRunner {
    calls: RefCell<Vec<RecordedCall>>,
    links: RefCell<HashSet<String>>,
    rules: RefCell<HashSet<(String, String)>>,
    nft_table: Cell<bool>,
    failures: RefCell<Vec<(String, Vec<String>, String)>>,
    setconf_files: RefCell<Vec<(String, String)>>,
    nft_files: RefCell<Vec<String>>,
}

impl MockRunner {
    fn with_links(links: &[&str]) -> Self {
        let mock = Self::default();
        *mock.links.borrow_mut() = links.iter().map(|name| name.to_string()).collect();
        mock
    }

    /// Сбой команды: программа + префикс аргументов, код 1 и сообщение.
    fn fail_command(&self, program: &str, args_prefix: &[&str], message: &str) {
        self.failures.borrow_mut().push((
            program.to_string(),
            args_prefix.iter().map(|arg| arg.to_string()).collect(),
            message.to_string(),
        ));
    }

    /// Команды строкой; пути временных файлов нормализуются в `<tmp>`.
    fn commands(&self) -> Vec<String> {
        self.calls
            .borrow()
            .iter()
            .map(|call| {
                let mut line = call.program.clone();
                for arg in &call.args {
                    line.push(' ');
                    if arg.contains("vpn-chain-awg-") {
                        line.push_str("<tmp>");
                    } else {
                        line.push_str(arg);
                    }
                }
                line
            })
            .collect()
    }

    fn spawn_count(&self) -> usize {
        self.calls
            .borrow()
            .iter()
            .filter(|call| call.spawned)
            .count()
    }

    fn links(&self) -> HashSet<String> {
        self.links.borrow().clone()
    }

    fn rules(&self) -> HashSet<(String, String)> {
        self.rules.borrow().clone()
    }
}

impl CommandRunner for MockRunner {
    fn run(&self, program: &str, args: &[&str]) -> Result<CommandOutput, String> {
        let args: Vec<String> = args.iter().map(|arg| arg.to_string()).collect();
        self.calls.borrow_mut().push(RecordedCall {
            program: program.to_string(),
            args: args.clone(),
            spawned: false,
        });
        for (fail_program, prefix, message) in self.failures.borrow().iter() {
            if program == fail_program && args.starts_with(prefix) {
                return Ok(failure(message));
            }
        }
        let ok = CommandOutput {
            code: 0,
            stdout: String::new(),
            stderr: String::new(),
        };
        let slice: Vec<&str> = args.iter().map(String::as_str).collect();
        match (program, slice.as_slice()) {
            ("ip", ["link", "show", name]) => {
                if self.links.borrow().contains(*name) {
                    Ok(ok)
                } else {
                    Ok(failure(&format!("Device \"{name}\" does not exist.")))
                }
            }
            ("ip", ["link", "del", name]) => {
                if self.links.borrow_mut().remove(*name) {
                    Ok(ok)
                } else {
                    Ok(failure("Cannot find device"))
                }
            }
            ("ip", ["rule", "add", "fwmark", mark, "lookup", table]) => {
                if self
                    .rules
                    .borrow_mut()
                    .insert((mark.to_string(), table.to_string()))
                {
                    Ok(ok)
                } else {
                    Ok(failure("RTNETLINK answers: File exists"))
                }
            }
            ("ip", ["rule", "del", "fwmark", mark, "lookup", table]) => {
                if self
                    .rules
                    .borrow_mut()
                    .remove(&(mark.to_string(), table.to_string()))
                {
                    Ok(ok)
                } else {
                    Ok(failure("RTNETLINK answers: No such file or directory"))
                }
            }
            ("awg", ["setconf", iface, path]) => {
                let contents = std::fs::read_to_string(path).expect("setconf-файл существует");
                self.setconf_files
                    .borrow_mut()
                    .push((iface.to_string(), contents));
                Ok(ok)
            }
            ("nft", ["list", "table", "inet", "vpn_chain"]) => {
                if self.nft_table.get() {
                    Ok(ok)
                } else {
                    Ok(failure("Error: No such file or directory"))
                }
            }
            ("nft", ["-f", path]) => {
                let contents = std::fs::read_to_string(path).expect("nft-файл существует");
                self.nft_files.borrow_mut().push(contents);
                self.nft_table.set(true);
                Ok(ok)
            }
            ("nft", ["delete", "table", "inet", "vpn_chain"]) => {
                if self.nft_table.replace(false) {
                    Ok(ok)
                } else {
                    Ok(failure("Error: No such file or directory"))
                }
            }
            _ => Ok(ok),
        }
    }

    fn spawn(&self, program: &str, args: &[&str]) -> Result<(), String> {
        let args: Vec<String> = args.iter().map(|arg| arg.to_string()).collect();
        self.calls.borrow_mut().push(RecordedCall {
            program: program.to_string(),
            args: args.clone(),
            spawned: true,
        });
        if program == "amneziawg-go" && args.first().map(String::as_str) == Some("-f") {
            self.links.borrow_mut().insert(args[1].clone());
        }
        Ok(())
    }

    fn spawn_with_env(
        &self,
        program: &str,
        args: &[&str],
        _env: &[(&str, &str)],
    ) -> Result<(), String> {
        self.spawn(program, args)
    }
}

fn failure(message: &str) -> CommandOutput {
    CommandOutput {
        code: 1,
        stdout: String::new(),
        stderr: message.to_string(),
    }
}

#[test]
fn apply_runs_entrance_and_exit_command_sequence() {
    let mock = MockRunner::default();
    apply_awg(&sample_state(), &mock).unwrap();

    assert_eq!(
        mock.commands(),
        vec![
            // Вход: интерфейс, setconf, адрес, MTU, линк.
            "ip link show awg-in",
            "amneziawg-go -f awg-in",
            "ip link show awg-in",
            "awg setconf awg-in <tmp>",
            "ip addr replace 10.9.0.1/24 dev awg-in",
            "ip link set dev awg-in mtu 1280",
            "ip link set dev awg-in up",
            // tproxy-доставка: fwmark 1 -> таблица 100 -> lo, затем nft.
            "ip rule del fwmark 0x1 lookup 100",
            "ip rule add fwmark 0x1 lookup 100",
            "ip route replace local default dev lo table 100",
            "nft -f <tmp>",
            // Выход se: интерфейс + политика fwmark 0x100 -> таблица 256.
            "ip link show awg-se",
            "amneziawg-go -f awg-se",
            "ip link show awg-se",
            "awg setconf awg-se <tmp>",
            "ip addr replace 10.8.0.2/32 dev awg-se",
            "ip addr replace fd00::2/128 dev awg-se",
            "ip link set dev awg-se mtu 1280",
            "ip link set dev awg-se up",
            "ip rule del fwmark 0x100 lookup 256",
            "ip rule add fwmark 0x100 lookup 256",
            "ip route replace default dev awg-se table 256",
        ]
    );
    // Выход fi без AWG-пути команд не получает.
    assert!(!mock.commands().iter().any(|cmd| cmd.contains("awg-fi")));

    // Содержимое setconf: вход — пир на юзера, выход — без Address/DNS/MTU.
    let setconf = mock.setconf_files.borrow();
    let entrance = &setconf[0].1;
    assert!(entrance.contains("PublicKey = alice-awg-public-key"));
    assert!(entrance.contains("AllowedIPs = 10.9.0.2/32"));
    assert!(!entrance.contains("Address ="));
    let exit = &setconf[1].1;
    assert!(!exit.contains("Address ="));
    assert!(!exit.contains("DNS ="));
    assert!(!exit.contains("MTU ="));
    assert!(exit.contains("Jc = 4"));
    assert!(exit.contains("I1 = <b 0xdeadbeef>"));

    // Временные файлы удалены после команд.
    for call in mock.calls.borrow().iter() {
        for arg in &call.args {
            if arg.contains("vpn-chain-awg-") {
                assert!(!Path::new(arg).exists(), "временный файл не удалён: {arg}");
            }
        }
    }
}

#[test]
fn second_apply_is_idempotent() {
    let mock = MockRunner::default();
    let state = sample_state();
    apply_awg(&state, &mock).unwrap();
    let after_first = mock.spawn_count();
    apply_awg(&state, &mock).unwrap();

    // Интерфейсы не пересоздаются, правила не дублируются (del перед add).
    assert_eq!(mock.spawn_count(), after_first);
    assert_eq!(
        mock.links(),
        HashSet::from(["awg-in".to_string(), "awg-se".to_string()])
    );
    assert_eq!(
        mock.rules(),
        HashSet::from([
            ("0x1".to_string(), "100".to_string()),
            ("0x100".to_string(), "256".to_string()),
        ])
    );
    assert!(mock.nft_table.get());
}

#[test]
fn existing_interfaces_are_not_recreated() {
    // Интерфейсы уже подняты (например, systemd-юнитом): spawn не нужен.
    let mock = MockRunner::with_links(&["awg-in", "awg-se"]);
    apply_awg(&sample_state(), &mock).unwrap();
    assert_eq!(mock.spawn_count(), 0);
    assert_eq!(mock.setconf_files.borrow().len(), 2);
}

#[test]
fn release_absent_is_not_error() {
    let mock = MockRunner::default();
    release_awg(&sample_state(), None, &mock).unwrap();
    let commands = mock.commands();
    assert!(!commands.iter().any(|cmd| cmd.starts_with("ip link del")));
    assert!(!commands.iter().any(|cmd| cmd.starts_with("nft delete")));
    assert!(mock.links().is_empty());
    assert!(mock.rules().is_empty());
}

#[test]
fn release_removes_interfaces_rules_and_nft() {
    let mock = MockRunner::default();
    let state = sample_state();
    apply_awg(&state, &mock).unwrap();
    release_awg(&state, None, &mock).unwrap();

    assert!(mock.links().is_empty());
    assert!(mock.rules().is_empty());
    assert!(!mock.nft_table.get());
    let commands = mock.commands();
    for expected in [
        "ip rule del fwmark 0x100 lookup 256",
        "ip route flush table 256",
        "ip link del awg-se",
        "nft delete table inet vpn_chain",
        "ip rule del fwmark 0x1 lookup 100",
        "ip route flush table 100",
        "ip link del awg-in",
    ] {
        assert!(
            commands.iter().any(|cmd| cmd == expected),
            "нет команды: {expected}"
        );
    }
}

#[test]
fn release_single_exit_keeps_entrance() {
    let mock = MockRunner::default();
    let state = sample_state();
    apply_awg(&state, &mock).unwrap();
    release_awg(&state, Some("se"), &mock).unwrap();

    assert_eq!(mock.links(), HashSet::from(["awg-in".to_string()]));
    assert_eq!(
        mock.rules(),
        HashSet::from([("0x1".to_string(), "100".to_string())])
    );
    assert!(mock.nft_table.get());
}

#[test]
fn release_entrance_by_name_keeps_exits_running() {
    // Отзыв входа на живом сервере: `awg release --name awg-in` обязан снять
    // только вход. Без этого name трактуется как выход (исчез бы интерфейс
    // awg-awg-in, которого нет), а release без имени снял бы живые выходы.
    let mock = MockRunner::default();
    let state = sample_state();
    apply_awg(&state, &mock).unwrap();
    // Команды самого release: apply тоже делает идемпотентные `ip rule del`.
    let applied = mock.commands().len();
    release_awg(&state, Some("awg-in"), &mock).unwrap();
    let commands = mock.commands();
    let released = &commands[applied..];
    let released_has = |needle: &str| released.iter().any(|cmd| cmd == needle);

    assert_eq!(
        mock.links(),
        HashSet::from(["awg-se".to_string()]),
        "интерфейс выхода должен остаться"
    );
    assert_eq!(
        mock.rules(),
        HashSet::from([("0x100".to_string(), "256".to_string())]),
        "маршрутизация выхода должна остаться"
    );
    assert!(
        !mock.nft_table.get(),
        "nft-правила входа относятся ко входу и снимаются"
    );
    assert!(released_has("ip rule del fwmark 0x1 lookup 100"));
    assert!(released_has("nft delete table inet vpn_chain"));
    assert!(released_has("ip link del awg-in"));
    for forbidden in [
        "ip rule del fwmark 0x100 lookup 256",
        "ip route flush table 256",
        "ip link del awg-se",
    ] {
        assert!(
            !released_has(forbidden),
            "release входа не должен трогать выход: {forbidden}"
        );
    }

    // Короткое имя тоже работает (интерфейс входа — awg-in)
    release_awg(&state, Some("in"), &mock).unwrap();
}

#[test]
fn release_missing_exit_removes_interface_by_name() {
    // Выход уже удалён из состояния, но интерфейс остался: снимаем по имени,
    // без правил/таблицы (fwmark неизвестен).
    let mock = MockRunner::with_links(&["awg-missing"]);
    release_awg(&sample_state(), Some("missing"), &mock).unwrap();
    assert!(mock.links().is_empty());
    assert!(mock
        .commands()
        .iter()
        .any(|cmd| cmd == "ip link del awg-missing"));
}

#[test]
fn release_does_not_require_valid_state() {
    // Изменённое/невалидное состояние (IPv6-подсеть входа) не мешает
    // teardown: интерфейсы выходов и вход снимаются по именам.
    let mut state = sample_state();
    state.entrance.awg.as_mut().unwrap().subnet = "fd00::/64".parse().unwrap();
    assert!(state.validate().is_err());

    let mock = MockRunner::default();
    apply_awg(&sample_state(), &mock).unwrap();
    release_awg(&state, None, &mock).unwrap();
    assert!(mock.links().is_empty());
    assert!(mock.rules().is_empty());
    assert!(!mock.nft_table.get());
}

#[test]
fn release_of_below_base_fwmark_leaves_tproxy_table_alone() {
    // Если в state оказался fwmark < 0x100 (например, 100 = таблица tproxy),
    // teardown снимает только интерфейс и не трогает правила/таблицу 100.
    let mut state = sample_state();
    state.exits[0].fwmark = 100;
    assert!(state.validate().is_err());

    let mock = MockRunner::with_links(&["awg-se"]);
    release_awg(&state, Some("se"), &mock).unwrap();
    assert!(mock.links().is_empty());
    assert!(!mock
        .commands()
        .iter()
        .any(|cmd| cmd.contains("lookup 100") || cmd.contains("flush table 100")));
}

#[test]
fn setconf_failure_rolls_back_created_entrance() {
    let mock = MockRunner::default();
    mock.fail_command("awg", &["setconf"], "тест: отказ setconf");
    let error = apply_awg(&sample_state(), &mock).unwrap_err();
    assert!(matches!(
        &error,
        AwgApplyError::Command { command, detail }
            if command.starts_with("awg setconf awg-in") && detail.contains("отказ setconf")
    ));

    // Созданный вход откатан: интерфейс, правила и nft сняты.
    assert!(mock.links().is_empty());
    assert!(mock.rules().is_empty());
    assert!(!mock.nft_table.get());
    let commands = mock.commands();
    assert!(commands.iter().any(|cmd| cmd == "ip link del awg-in"));
    // Выходы не применялись после сбоя входа.
    assert!(!commands.iter().any(|cmd| cmd.contains("awg-se")));
}

#[test]
fn exit_rule_failure_rolls_back_only_that_exit() {
    let mock = MockRunner::default();
    mock.fail_command(
        "ip",
        &["rule", "add", "fwmark", "0x100"],
        "тест: отказ rule",
    );
    let error = apply_awg(&sample_state(), &mock).unwrap_err();
    assert!(matches!(
        &error,
        AwgApplyError::Command { command, .. } if command == "ip rule add fwmark 0x100 lookup 256"
    ));

    // Вход остался рабочим, сбойный выход откатан целиком.
    assert_eq!(mock.links(), HashSet::from(["awg-in".to_string()]));
    assert_eq!(
        mock.rules(),
        HashSet::from([("0x1".to_string(), "100".to_string())])
    );
    assert!(mock.nft_table.get());
    assert!(mock
        .commands()
        .iter()
        .any(|cmd| cmd == "ip link del awg-se"));
}

#[test]
fn failure_on_existing_interface_does_not_delete_it() {
    // Живой интерфейс не удаляется при сбое повторного apply.
    let mock = MockRunner::with_links(&["awg-in"]);
    mock.fail_command("awg", &["setconf"], "тест: отказ setconf");
    assert!(apply_awg(&sample_state(), &mock).is_err());
    assert!(mock.links().contains("awg-in"));
    assert!(!mock
        .commands()
        .iter()
        .any(|cmd| cmd == "ip link del awg-in"));
}

#[test]
fn nft_rules_contain_tproxy_and_mandatory_input_accept() {
    let subnet: ipnet::IpNet = "10.9.0.0/24".parse().unwrap();
    let rules = entrance_nft_rules(&subnet);
    assert!(rules.contains("iifname \"awg-in\" ip saddr 10.9.0.0/24"));
    // nft требует явное семейство: без `ip` -> "conflicting protocols specified".
    assert!(rules.contains("meta l4proto { tcp, udp } tproxy ip to :12345 meta mark set 1"));
    // Обязательный input accept: без него TPROXY dport != 443 дропаются (#7396).
    assert!(rules.contains("chain input"));
    assert!(rules.contains("meta mark 1 accept"));
    // Идемпотентность: своя таблица пересоздаётся целиком.
    assert!(rules.contains("delete table inet vpn_chain"));

    let subnet: ipnet::IpNet = "fd00::/64".parse().unwrap();
    assert!(entrance_nft_rules(&subnet).contains("ip6 saddr fd00::/64"));
}

#[test]
fn fwmark_below_base_rejected_before_any_command() {
    // 100 — десятичное: совпадает с таблицей tproxy 100, но ниже 0x100.
    let mut state = sample_state();
    state.exits[0].fwmark = 100;
    let mock = MockRunner::default();
    assert!(matches!(
        apply_awg(&state, &mock),
        Err(AwgApplyError::InvalidState(StateError::FwmarkBelowBase(
            100
        )))
    ));
    assert!(mock.commands().is_empty());
}

#[test]
fn too_long_exit_name_rejected() {
    let mut state = sample_state();
    // awg- + 12 символов = 16 > IFNAMSIZ - 1.
    state.exits[0].name = "abcdefghijkl".to_string();
    let mock = MockRunner::default();
    assert!(matches!(
        apply_awg(&state, &mock),
        Err(AwgApplyError::InterfaceNameTooLong { .. })
    ));
    assert!(!mock
        .commands()
        .iter()
        .any(|cmd| cmd.contains("abcdefghijkl")));
}

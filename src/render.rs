//! Детерминированный рендер xray-конфига из состояния и списков (xray-rendering).
//!
//! Рендер чистый: использует только [`State`] и [`Lists`], не обращается к сети
//! и не меняет состояние. Одинаковые входы дают побайтово идентичный JSON
//! (списки нормализуются сортировкой, ключи объектов стабильны).
//!
//! Порядок роутинга (design D3/D4/D5): служебные правила (тестовые SOCKS, api,
//! перехват DNS, блок QUIC) → private → пины → RU → списки → кастомные direct →
//! маршрут по умолчанию.

use std::collections::BTreeSet;
use std::net::IpAddr;

use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use thiserror::Error;

use crate::state::{DefaultRoute, ForceMode, PathKind, RealityPath, State, StateError, XhttpPath};

/// Списки доменов/подсетей для роутинга (загрузчик списков — веха M2).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Lists {
    /// Заблокированные домены (antifilter / itdoginfo inside) → через цепочку.
    #[serde(default)]
    pub blocked_domains: Vec<String>,
    /// Заблокированные подсети → через цепочку.
    #[serde(default)]
    pub blocked_subnets: Vec<IpNet>,
    /// RU-сервисы с геоблоком (itdoginfo outside) → напрямую.
    #[serde(default)]
    pub ru_domains: Vec<String>,
    /// RU-подсети из списка outside → напрямую.
    #[serde(default)]
    pub ru_subnets: Vec<IpNet>,
}

/// Ошибки рендеринга.
#[derive(Debug, Error)]
pub enum RenderError {
    #[error("невалидное состояние: {0}")]
    InvalidState(#[from] StateError),
    #[error("сериализация xray-конфига: {0}")]
    Serialize(#[from] serde_json::Error),
    #[error("слишком много путей выходов: порт тестового SOCKS {0} совпадает со служебным портом tproxy")]
    SocksPortConflict(u16),
    #[error("слишком много путей выходов: порты тестовых SOCKS исчерпаны после {0}")]
    SocksPortExhausted(u16),
}

const REALITY_INBOUND_TAG: &str = "reality-in";
const TPROXY_INBOUND_TAG: &str = "awg-tproxy";
const API_TAG: &str = "api";
const DIRECT_TAG: &str = "direct";
const BLOCK_TAG: &str = "block";
const DNS_OUTBOUND_TAG: &str = "dns-out";
pub(crate) const GLOBAL_BALANCER_TAG: &str = "bal-auto";

/// Порт dokodemo-door tproxy-инбаунда (nftables перенаправляет сюда AWG-подсеть).
/// Общий с awg_apply: nft tproxy обязан целиться в тот же порт.
pub(crate) const TPROXY_PORT: u16 = 12345;
/// Порт локального dokodemo-door для gRPC API (stats).
const API_PORT: u16 = 10085;
/// Первый порт тестовых SOCKS; далее по одному на путь в порядке рендера.
const SOCKS_PORT_BASE: u16 = 10800;

/// RU-резолвер (публичный Yandex DNS): RU-сайты получают RU-CDN-IP → geoip:ru →
/// напрямую (design D4).
const RU_RESOLVER: &str = "77.88.8.8";
/// GET-проба дочитывает тело 64 КБ — ловит заморозку после ~16 КБ;
/// generate_204 заморозку не видит (грабля 1).
const PROBE_DESTINATION: &str = "https://speed.cloudflare.com/__down?bytes=65536";
/// uTLS-отпечаток по умолчанию, если в пути не задан.
const DEFAULT_FINGERPRINT: &str = "chrome";

/// Рендерит xray-конфиг в детерминированный JSON-текст.
pub fn render(state: &State, lists: &Lists) -> Result<String, RenderError> {
    let value = render_value(state, lists)?;
    Ok(serde_json::to_string_pretty(&value)? + "\n")
}

/// Рендерит xray-конфиг в JSON-значение (для тестов и применения).
pub fn render_value(state: &State, lists: &Lists) -> Result<Value, RenderError> {
    state.validate()?;
    let lists = lists.normalized();

    // tproxy-инбаунд — только при настроенном AWG-входе: без него это
    // публичный dokodemo-door-слушатель без аутентификации (закрыт был лишь
    // ufw), а состояние обязано быть единственным источником правды.
    let mut inbounds = vec![reality_inbound(state)];
    if state.entrance.awg.is_some() {
        inbounds.push(tproxy_inbound());
    }
    inbounds.push(api_inbound());
    let mut outbounds = Vec::new();
    let mut balancers = Vec::new();
    let mut probe_subjects = Vec::new();
    let mut global_selector = Vec::new();
    let mut socks_rules = Vec::new();

    let plan = probe_plan(state)?;

    for exit in &state.exits {
        let mut exit_selector = Vec::new();
        for path in plan.iter().filter(|p| p.exit == exit.name) {
            let kind = path.kind;
            let tag = path.tag.clone();
            outbounds.push(match kind {
                PathKind::Reality => {
                    reality_outbound(&tag, exit.reality.as_ref().expect("путь проверен наличием"))
                }
                PathKind::Xhttp => {
                    xhttp_outbound(&tag, exit.xhttp.as_ref().expect("путь проверен наличием"))
                }
                PathKind::Awg => awg_outbound(&tag, exit.fwmark),
            });
            // Проба покрывает ВСЕ пути, включая awg и пути вне force.
            probe_subjects.push(tag.clone());
            // force ограничивает перебор balancer'а одним протоколом.
            if force_allows(exit.force, kind) {
                exit_selector.push(tag.clone());
                global_selector.push(tag.clone());
            }
            // Тестовый SOCKS на путь: строго 127.0.0.1, порт из общего плана.
            let socks_tag = format!("socks-{tag}");
            inbounds.push(socks_inbound(&socks_tag, path.socks_port));
            socks_rules.push(json!({
                "type": "field",
                "inboundTag": [socks_tag],
                "outboundTag": tag,
            }));
        }
        balancers.push(json!({
            "tag": exit_balancer_tag(&exit.name),
            "selector": exit_selector,
            // Строгий пин: при недоступности всех путей выхода трафик НЕ уходит
            // на другие выходы и не утекает напрямую — блокируется.
            "fallbackTag": BLOCK_TAG,
            "strategy": {"type": "leastPing"},
        }));
    }

    outbounds.push(direct_outbound(state.entrance.ru_egress_ip));
    outbounds.push(json!({"tag": BLOCK_TAG, "protocol": "blackhole"}));
    outbounds.push(json!({"tag": DNS_OUTBOUND_TAG, "protocol": "dns"}));

    let has_paths = !global_selector.is_empty();
    if has_paths {
        balancers.push(json!({
            "tag": GLOBAL_BALANCER_TAG,
            "selector": global_selector,
            "fallbackTag": DIRECT_TAG,
            "strategy": {"type": "leastPing"},
        }));
    }
    // Без выходов bal-auto пуст и всегда дал бы fallback на direct —
    // маршрутизируем на direct напрямую, без невалидного пустого balancer'а.
    let blocked_target = if has_paths {
        json!({"balancerTag": GLOBAL_BALANCER_TAG})
    } else {
        json!({"outboundTag": DIRECT_TAG})
    };

    let routing = json!({
        "domainStrategy": "IPIfNonMatch",
        "rules": routing_rules(state, &lists, &socks_rules, &blocked_target, has_paths),
        "balancers": balancers,
    });

    // Access-лог включается состоянием (M9): одна строка на соединение с
    // inbound/outbound-тегами — источник бегущего списка панели. Уровень
    // журнала ошибок от наличия access-лога не зависит и остаётся warning:
    // информационные строки диспатча не должны забивать journal на входе.
    // См. design D1.
    let mut log = json!({ "loglevel": "warning" });
    if state.panel.access_log.enabled {
        log["access"] = json!(state.panel.access_log.path.display().to_string());
    }

    let mut config = json!({
        "log": log,
        "inbounds": inbounds,
        "outbounds": outbounds,
        "routing": routing,
        "dns": {"servers": [RU_RESOLVER]},
        "stats": {},
        "api": {
            "tag": API_TAG,
            "services": ["HandlerService", "StatsService", "LoggerService", "RoutingService"]
        },
        "policy": {
            // statsUserOnline включает онлайн-карту (user>>><email>>>online):
            // без неё `xray api statsonlineiplist -all` отвечает {} (v26.11.9,
            // app/dispatcher/default.go:182 gated by policy.Stats.UserOnline).
            "levels": {"0": {"statsUserUplink": true, "statsUserDownlink": true, "statsUserOnline": true}},
            "system": {
                "statsInboundUplink": true,
                "statsInboundDownlink": true,
                "statsOutboundUplink": true,
                "statsOutboundDownlink": true,
            },
        },
    });
    if has_paths {
        config["burstObservatory"] = json!({
            "subjectSelector": probe_subjects,
            "pingConfig": {
                "destination": PROBE_DESTINATION,
                "interval": state.probes.interval,
                "sampling": state.probes.sampling,
                "timeout": state.probes.timeout,
            },
        });
    }
    Ok(config)
}

/// Детерминированный план проб: путь → тег → порт тестового SOCKS.
/// Рендер и контроллер перебора используют один и тот же порядок,
/// расхождение нумерации портов невозможно.
pub fn probe_plan(state: &State) -> Result<Vec<ProbePath>, RenderError> {
    state.validate()?;
    let mut plan = Vec::new();
    let mut socks_port = SOCKS_PORT_BASE;
    for exit in &state.exits {
        for kind in exit.effective_queue() {
            plan.push(ProbePath {
                exit: exit.name.clone(),
                kind,
                tag: path_tag(&exit.name, kind),
                socks_port,
            });
            socks_port = next_socks_port(socks_port)?;
        }
    }
    Ok(plan)
}

/// Путь выхода с детерминированным портом тестового SOCKS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbePath {
    pub exit: String,
    pub kind: PathKind,
    pub tag: String,
    pub socks_port: u16,
}

impl ProbePath {
    /// Тег балансировщика своего выхода.
    pub fn balancer_tag(&self) -> String {
        exit_balancer_tag(&self.exit)
    }
}

fn path_tag(exit_name: &str, kind: PathKind) -> String {
    format!("{exit_name}-{}", kind.suffix())
}

fn exit_balancer_tag(exit_name: &str) -> String {
    format!("bal-{exit_name}")
}

fn force_allows(force: ForceMode, kind: PathKind) -> bool {
    match force {
        ForceMode::Auto => true,
        ForceMode::Reality => kind == PathKind::Reality,
        ForceMode::Xhttp => kind == PathKind::Xhttp,
        ForceMode::Awg => kind == PathKind::Awg,
    }
}

fn fingerprint_or_default(fingerprint: &str) -> &str {
    if fingerprint.trim().is_empty() {
        DEFAULT_FINGERPRINT
    } else {
        fingerprint
    }
}

fn reality_outbound(tag: &str, path: &RealityPath) -> Value {
    let mut user = json!({"id": path.uuid, "encryption": "none"});
    if let Some(flow) = &path.flow {
        user["flow"] = json!(flow);
    }
    json!({
        "tag": tag,
        "protocol": "vless",
        "settings": {"vnext": [{
            "address": path.address,
            "port": path.port,
            "users": [user],
        }]},
        "streamSettings": {
            "network": "raw",
            "security": "reality",
            "realitySettings": {
                "serverName": path.server_name,
                "publicKey": path.public_key,
                "shortId": path.short_id,
                "fingerprint": fingerprint_or_default(&path.fingerprint),
            },
        },
    })
}

fn xhttp_outbound(tag: &str, path: &XhttpPath) -> Value {
    let mut stream = json!({
        "network": "xhttp",
        "xhttpSettings": {
            "host": path.host,
            "path": path.path,
            "mode": path.mode,
        },
    });
    if let Some(public_key) = &path.public_key {
        // XHTTP поверх Reality (chain-инбаунды выходов): без сертификата,
        // сервер проверяется через Reality-ключ и shortId.
        stream["security"] = json!("reality");
        stream["realitySettings"] = json!({
            "serverName": path.server_name,
            "publicKey": public_key,
            "shortId": path.short_id,
            "fingerprint": fingerprint_or_default(&path.fingerprint),
        });
    } else {
        stream["security"] = json!("tls");
        stream["tlsSettings"] = json!({
            "serverName": path.server_name,
            "fingerprint": fingerprint_or_default(&path.fingerprint),
            "alpn": ["h2"],
        });
    }
    json!({
        "tag": tag,
        "protocol": "vless",
        "settings": {"vnext": [{
            "address": path.address,
            "port": path.port,
            "users": [{"id": path.uuid, "encryption": "none"}],
        }]},
        "streamSettings": stream,
    })
}

/// AWG-путь в xray — freedom с fwmark: маркированные пакеты nftables заводит
/// в туннель awg-exit (сам туннель поднимается вне xray, веха M3).
fn awg_outbound(tag: &str, fwmark: u32) -> Value {
    json!({
        "tag": tag,
        "protocol": "freedom",
        "streamSettings": {"sockopt": {"mark": fwmark}},
    })
}

fn direct_outbound(ru_egress_ip: Option<IpAddr>) -> Value {
    let mut outbound = json!({"tag": DIRECT_TAG, "protocol": "freedom"});
    // D5: v1 — один IP; sendThrough только когда задан второй адрес.
    if let Some(ip) = ru_egress_ip {
        outbound["sendThrough"] = json!(ip.to_string());
    }
    outbound
}

fn reality_inbound(state: &State) -> Value {
    let clients: Vec<Value> = state
        .users
        .iter()
        // Отключённая учётка (M5) не попадает в клиентов инбаунда; identity
        // остаются в state и возвращаются при включении без смены ключей.
        .filter(|user| user.enabled)
        .map(|user| {
            json!({
                "id": user.reality_uuid,
                // Стабильный ярлык для stats, не display-имя (D1: identity не
                // меняется при переименовании).
                "email": user.reality_email(),
                "flow": "xtls-rprx-vision",
            })
        })
        .collect();
    json!({
        "tag": REALITY_INBOUND_TAG,
        "port": 443,
        "protocol": "vless",
        "settings": {"clients": clients, "decryption": "none"},
        "streamSettings": {
            "network": "raw",
            "security": "reality",
            "realitySettings": {
                // Self-steal: без Reality-авторизации зонд попадает на свой сайт.
                "dest": state.entrance.reality.dest,
                "serverNames": [state.entrance.domain],
                "privateKey": state.entrance.reality.private_key,
                "shortIds": state.entrance.reality.short_ids,
            },
        },
        "sniffing": {"enabled": true, "destOverride": ["http", "tls", "quic"], "routeOnly": true},
    })
}

fn tproxy_inbound() -> Value {
    json!({
        "tag": TPROXY_INBOUND_TAG,
        // TPROXY доставляет пакеты с исходным dst — сокет обязан быть wildcard,
        // иначе ядро не находит слушателя. Снаружи порт закрыт nft-правилом.
        "listen": "0.0.0.0",
        "port": TPROXY_PORT,
        "protocol": "dokodemo-door",
        "settings": {"network": "tcp,udp", "followRedirect": true},
        "streamSettings": {"sockopt": {"tproxy": "tproxy"}},
        "sniffing": {"enabled": true, "destOverride": ["http", "tls", "quic"], "routeOnly": true},
    })
}

fn socks_inbound(tag: &str, port: u16) -> Value {
    json!({
        "tag": tag,
        "listen": "127.0.0.1",
        "port": port,
        "protocol": "socks",
        "settings": {"auth": "noauth", "udp": true},
    })
}

/// Следующий порт тестового SOCKS. Коллизия со служебным портом tproxy и
/// переполнение u16 возвращаются понятной ошибкой рендера, а не молча теряются.
fn next_socks_port(port: u16) -> Result<u16, RenderError> {
    let next = port
        .checked_add(1)
        .ok_or(RenderError::SocksPortExhausted(port))?;
    if next == TPROXY_PORT {
        return Err(RenderError::SocksPortConflict(next));
    }
    Ok(next)
}

fn api_inbound() -> Value {
    json!({
        "tag": API_TAG,
        "listen": "127.0.0.1",
        "port": API_PORT,
        "protocol": "dokodemo-door",
        "settings": {"address": "127.0.0.1"},
    })
}

fn routing_rules(
    state: &State,
    lists: &Lists,
    socks_rules: &[Value],
    blocked_target: &Value,
    has_paths: bool,
) -> Vec<Value> {
    let mut rules = Vec::new();

    // Служебные правила: тестовые SOCKS принудительно идут своим путём,
    // api — в HandlerService, DNS AWG-пиров перехватывается в dns-модуль,
    // QUIC с AWG-входа блокируется (UDP через tproxy не идёт в XHTTP, D4).
    rules.extend(socks_rules.iter().cloned());
    rules.push(json!({"type": "field", "inboundTag": [API_TAG], "outboundTag": API_TAG}));
    // Правила по tproxy-инбаунду эмитятся только вместе с самим инбаундом
    // (см. render_value): ссылка на несуществующий inboundTag — ошибка в xray.
    if state.entrance.awg.is_some() {
        rules.push(json!({
            "type": "field",
            "inboundTag": [TPROXY_INBOUND_TAG],
            // DNS пиров бывает и по TCP (RFC 7766): перехватываем оба транспорта,
            // иначе TCP/53 уходил бы в туннель мимо dns-модуля.
            "network": "tcp,udp",
            "port": 53,
            "outboundTag": DNS_OUTBOUND_TAG,
        }));
        rules.push(json!({
            "type": "field",
            "inboundTag": [TPROXY_INBOUND_TAG],
            "network": "udp",
            "port": 443,
            "outboundTag": BLOCK_TAG,
        }));
    }

    // private → direct.
    rules.push(json!({"type": "field", "ip": ["geoip:private"], "outboundTag": DIRECT_TAG}));

    // Строгие пины → balancer закреплённого выхода (без перехода на другие).
    // ruleTag нужен для живых операций: `xray api rmrules <pin:…>` и сверка
    // правил в `lsrules` (домены в состоянии уникальны — validate это держит).
    for pin in &state.pins {
        rules.push(json!({
            "type": "field",
            "ruleTag": format!("pin:{}", pin.domain),
            "domain": [pin.domain],
            "balancerTag": exit_balancer_tag(&pin.exit),
        }));
    }

    // RU → direct. Домены и IP — отдельные правила: поля внутри одного
    // правила объединяются по И, а нужен ИЛИ.
    let mut ru_domains = vec![
        "geosite:category-ru".to_string(),
        "domain:ru".to_string(),
        "domain:su".to_string(),
        "domain:xn--p1ai".to_string(),
    ];
    ru_domains.extend(lists.ru_domains.iter().cloned());
    rules.push(json!({"type": "field", "domain": ru_domains, "outboundTag": DIRECT_TAG}));
    let mut ru_ips = vec!["geoip:ru".to_string()];
    ru_ips.extend(lists.ru_subnets.iter().map(IpNet::to_string));
    rules.push(json!({"type": "field", "ip": ru_ips, "outboundTag": DIRECT_TAG}));

    // Заблокированные списки + кастомные blocked → bal-auto.
    let mut blocked_domains = lists.blocked_domains.clone();
    blocked_domains.extend(state.custom_blocked.iter().cloned());
    if !blocked_domains.is_empty() {
        let mut rule = json!({"type": "field", "domain": blocked_domains});
        merge_target(&mut rule, blocked_target);
        rules.push(rule);
    }
    if !lists.blocked_subnets.is_empty() {
        let subnets: Vec<String> = lists.blocked_subnets.iter().map(IpNet::to_string).collect();
        let mut rule = json!({"type": "field", "ip": subnets});
        merge_target(&mut rule, blocked_target);
        rules.push(rule);
    }

    // Кастомные direct → direct.
    if !state.custom_direct.is_empty() {
        rules.push(json!({
            "type": "field",
            "domain": state.custom_direct,
            "outboundTag": DIRECT_TAG,
        }));
    }

    // Маршрут по умолчанию: явное catch-all правило.
    let mut default_rule = json!({"type": "field", "network": "tcp,udp"});
    match state.default_route {
        DefaultRoute::Balancer if has_paths => {
            default_rule["balancerTag"] = json!(GLOBAL_BALANCER_TAG);
        }
        _ => {
            default_rule["outboundTag"] = json!(DIRECT_TAG);
        }
    }
    rules.push(default_rule);

    rules
}

fn merge_target(rule: &mut Value, target: &Value) {
    for (key, value) in target.as_object().expect("цель маршрута — объект") {
        rule[key] = value.clone();
    }
}

impl Lists {
    /// Сортировка и дедупликация: порядок записей во входных списках не влияет
    /// на рендер (детерминированность).
    fn normalized(&self) -> Lists {
        fn sorted_strings(values: &[String]) -> Vec<String> {
            values
                .iter()
                .cloned()
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect()
        }
        fn sorted_subnets(values: &[IpNet]) -> Vec<IpNet> {
            values
                .iter()
                .copied()
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect()
        }
        Lists {
            blocked_domains: sorted_strings(&self.blocked_domains),
            blocked_subnets: sorted_subnets(&self.blocked_subnets),
            ru_domains: sorted_strings(&self.ru_domains),
            ru_subnets: sorted_subnets(&self.ru_subnets),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::{
        AwgInbound, AwgPath, Entrance, Exit, Panel, Pin, Probes, RealityInbound, User,
    };

    fn sample_state() -> State {
        State {
            entrance: Entrance {
                domain: "vpn.example.org".to_string(),
                reality: RealityInbound {
                    private_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string(),
                    short_ids: vec!["ab12".to_string()],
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
                awg_public_key: "user-awg-public-key".to_string(),
                awg_address: "10.9.0.2".parse().unwrap(),
                enabled: true,
                sub_token: None,
                awg_client_private_key: None,
            }],
            exits: vec![
                Exit {
                    name: "se".to_string(),
                    fwmark: 0x100,
                    force: ForceMode::Auto,
                    reality: Some(RealityPath {
                        address: "se.example.net".to_string(),
                        port: 443,
                        uuid: "22222222-2222-2222-2222-222222222222".to_string(),
                        server_name: "www.example.com".to_string(),
                        public_key: "reality-public-key".to_string(),
                        short_id: "ab12".to_string(),
                        fingerprint: "chrome".to_string(),
                        flow: Some("xtls-rprx-vision".to_string()),
                    }),
                    xhttp: Some(XhttpPath {
                        address: "se.example.net".to_string(),
                        port: 8443,
                        uuid: "33333333-3333-3333-3333-333333333333".to_string(),
                        server_name: "cdn.example.com".to_string(),
                        path: "/xhttp".to_string(),
                        mode: "auto".to_string(),
                        host: "cdn.example.com".to_string(),
                        fingerprint: "chrome".to_string(),
                        public_key: None,
                        short_id: String::new(),
                    }),
                    awg: Some(AwgPath {
                        endpoint_host: "se.example.net".to_string(),
                        endpoint_port: 51820,
                        private_key: "awg-private-key".to_string(),
                        peer_public_key: "awg-peer-public-key".to_string(),
                        preshared_key: None,
                        address: vec!["10.8.1.2/32".parse().unwrap()],
                        dns: vec![],
                        mtu: Some(1280),
                        allowed_ips: vec!["0.0.0.0/0".parse().unwrap()],
                        keepalive: Some(25.into()),
                        obfuscation: Default::default(),
                    }),
                    path_order: None,
                },
                Exit {
                    name: "nl".to_string(),
                    fwmark: 0x101,
                    force: ForceMode::Auto,
                    reality: None,
                    xhttp: Some(XhttpPath {
                        address: "nl.example.net".to_string(),
                        port: 443,
                        uuid: "44444444-4444-4444-4444-444444444444".to_string(),
                        server_name: "cdn.example.com".to_string(),
                        path: "/x".to_string(),
                        mode: "auto".to_string(),
                        host: "cdn.example.com".to_string(),
                        fingerprint: String::new(),
                        public_key: None,
                        short_id: String::new(),
                    }),
                    awg: None,
                    path_order: None,
                },
            ],
            pins: vec![Pin {
                domain: "pinned.example.org".to_string(),
                exit: "se".to_string(),
            }],
            custom_direct: vec!["direct.example.org".to_string()],
            custom_blocked: vec!["blocked.example.org".to_string()],
            probes: Probes {
                interval: "30s".to_string(),
                sampling: 3,
                timeout: "10s".to_string(),
            },
            default_route: DefaultRoute::Balancer,
            panel: Panel::default(),
        }
    }

    fn sample_lists() -> Lists {
        Lists {
            blocked_domains: vec!["blocked.example.net".to_string()],
            blocked_subnets: vec!["203.0.113.0/24".parse().unwrap()],
            ru_domains: vec!["ru-service.example.net".to_string()],
            ru_subnets: vec!["198.51.100.0/24".parse().unwrap()],
        }
    }

    fn rendered() -> Value {
        render_value(&sample_state(), &sample_lists()).unwrap()
    }

    fn outbound<'a>(config: &'a Value, tag: &str) -> &'a Value {
        config["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == tag)
            .unwrap_or_else(|| panic!("outbound {tag} не найден"))
    }

    fn inbound<'a>(config: &'a Value, tag: &str) -> &'a Value {
        config["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["tag"] == tag)
            .unwrap_or_else(|| panic!("inbound {tag} не найден"))
    }

    /// Есть ли инбаунд с таким тегом (в отличие от `inbound` — без паники).
    fn has_inbound(config: &Value, tag: &str) -> bool {
        config["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["tag"] == tag)
    }

    fn rules(config: &Value) -> &[Value] {
        config["routing"]["rules"].as_array().unwrap()
    }

    fn rule_index(config: &Value, pred: impl Fn(&Value) -> bool) -> usize {
        rules(config)
            .iter()
            .position(pred)
            .expect("правило не найдено")
    }

    fn has_str(value: &Value, needle: &str) -> bool {
        value
            .as_array()
            .map(|items| items.iter().any(|item| item == needle))
            .unwrap_or(false)
    }

    // 4.1 Outbound'ы путей.

    #[test]
    fn reality_outbound_structure() {
        let config = rendered();
        let out = outbound(&config, "se-reality");
        assert_eq!(out["protocol"], "vless");
        let vnext = &out["settings"]["vnext"][0];
        assert_eq!(vnext["address"], "se.example.net");
        assert_eq!(vnext["port"], 443);
        assert_eq!(
            vnext["users"][0]["id"],
            "22222222-2222-2222-2222-222222222222"
        );
        assert_eq!(vnext["users"][0]["encryption"], "none");
        assert_eq!(vnext["users"][0]["flow"], "xtls-rprx-vision");
        let stream = &out["streamSettings"];
        assert_eq!(stream["network"], "raw");
        assert_eq!(stream["security"], "reality");
        assert_eq!(stream["realitySettings"]["serverName"], "www.example.com");
        assert_eq!(stream["realitySettings"]["publicKey"], "reality-public-key");
        assert_eq!(stream["realitySettings"]["shortId"], "ab12");
        assert_eq!(stream["realitySettings"]["fingerprint"], "chrome");
    }

    #[test]
    fn xhttp_outbound_structure() {
        let config = rendered();
        let out = outbound(&config, "se-xhttp");
        assert_eq!(out["protocol"], "vless");
        assert_eq!(out["settings"]["vnext"][0]["port"], 8443);
        let stream = &out["streamSettings"];
        assert_eq!(stream["network"], "xhttp");
        assert_eq!(stream["security"], "tls");
        assert_eq!(stream["tlsSettings"]["serverName"], "cdn.example.com");
        assert_eq!(stream["xhttpSettings"]["path"], "/xhttp");
        assert_eq!(stream["xhttpSettings"]["mode"], "auto");
        assert_eq!(stream["xhttpSettings"]["host"], "cdn.example.com");
    }

    #[test]
    fn xhttp_reality_outbound_structure() {
        let path = XhttpPath {
            address: "se.example.net".to_string(),
            port: 443,
            uuid: "33333333-3333-3333-3333-333333333333".to_string(),
            server_name: "www.twitch.tv".to_string(),
            path: "/vpn-chain-xhttp".to_string(),
            mode: "auto".to_string(),
            host: "www.twitch.tv".to_string(),
            fingerprint: "chrome".to_string(),
            public_key: Some("REALITY_PUB".to_string()),
            short_id: "ab12".to_string(),
        };
        let out = xhttp_outbound("se-xhttp", &path);
        let stream = &out["streamSettings"];
        assert_eq!(stream["network"], "xhttp");
        assert_eq!(stream["security"], "reality");
        assert!(stream.get("tlsSettings").is_none());
        assert_eq!(stream["realitySettings"]["serverName"], "www.twitch.tv");
        assert_eq!(stream["realitySettings"]["publicKey"], "REALITY_PUB");
        assert_eq!(stream["realitySettings"]["shortId"], "ab12");
        assert_eq!(stream["realitySettings"]["fingerprint"], "chrome");
        assert_eq!(stream["xhttpSettings"]["path"], "/vpn-chain-xhttp");
        assert_eq!(stream["xhttpSettings"]["mode"], "auto");
    }

    #[test]
    fn empty_fingerprint_defaults_to_chrome() {
        let config = rendered();
        let out = outbound(&config, "nl-xhttp");
        assert_eq!(
            out["streamSettings"]["tlsSettings"]["fingerprint"],
            "chrome"
        );
    }

    #[test]
    fn awg_outbound_is_freedom_with_mark() {
        let config = rendered();
        let out = outbound(&config, "se-awg");
        assert_eq!(out["protocol"], "freedom");
        assert_eq!(out["streamSettings"]["sockopt"]["mark"], 0x100);
    }

    #[test]
    fn outbounds_order_is_stable() {
        let config = rendered();
        let tags: Vec<&str> = config["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .map(|o| o["tag"].as_str().unwrap())
            .collect();
        assert_eq!(
            tags,
            vec![
                "se-reality",
                "se-xhttp",
                "se-awg",
                "nl-xhttp",
                "direct",
                "block",
                "dns-out"
            ]
        );
    }

    // 4.2 Инбаунды.

    #[test]
    fn reality_inbound_self_steal() {
        let config = rendered();
        let inbound = inbound(&config, "reality-in");
        assert_eq!(inbound["port"], 443);
        assert_eq!(inbound["protocol"], "vless");
        let reality = &inbound["streamSettings"]["realitySettings"];
        assert_eq!(reality["dest"], "127.0.0.1:8443");
        assert_eq!(reality["serverNames"], json!(["vpn.example.org"]));
        assert_eq!(
            reality["privateKey"],
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        );
        assert_eq!(reality["shortIds"], json!(["ab12"]));
        let clients = inbound["settings"]["clients"].as_array().unwrap();
        assert_eq!(clients.len(), 1);
        assert_eq!(clients[0]["id"], "11111111-1111-1111-1111-111111111111");
        assert_eq!(clients[0]["email"], "user-1-reality");
        assert_eq!(clients[0]["flow"], "xtls-rprx-vision");
    }

    #[test]
    fn reality_inbound_skips_disabled_user() {
        // M5: отключённая учётка не попадает в клиентов инбаунда.
        let mut state = sample_state();
        state.users.push(User {
            id: 2,
            name: "bob".to_string(),
            reality_uuid: "22222222-2222-2222-2222-222222222222".to_string(),
            awg_public_key: "user-bob-awg-public-key".to_string(),
            awg_address: "10.9.0.3".parse().unwrap(),
            enabled: false,
            sub_token: None,
            awg_client_private_key: None,
        });
        let config = render_value(&state, &sample_lists()).expect("рендер");
        let inbound = inbound(&config, "reality-in");
        let clients = inbound["settings"]["clients"].as_array().unwrap();
        assert_eq!(clients.len(), 1);
        assert_eq!(clients[0]["email"], "user-1-reality");
        let emails: Vec<&str> = clients
            .iter()
            .map(|client| client["email"].as_str().unwrap_or_default())
            .collect();
        assert!(!emails.contains(&"user-2-reality"));
    }

    #[test]
    fn tproxy_inbound_sniffs_tls_http_quic() {
        let config = rendered();
        let inbound = inbound(&config, "awg-tproxy");
        assert_eq!(inbound["protocol"], "dokodemo-door");
        assert_eq!(inbound["listen"], "0.0.0.0");
        assert_eq!(inbound["settings"]["followRedirect"], true);
        assert_eq!(inbound["settings"]["network"], "tcp,udp");
        assert_eq!(inbound["streamSettings"]["sockopt"]["tproxy"], "tproxy");
        let sniffing = &inbound["sniffing"];
        assert_eq!(sniffing["enabled"], true);
        for proto in ["tls", "http", "quic"] {
            assert!(has_str(&sniffing["destOverride"], proto));
        }
    }

    #[test]
    fn socks_inbound_per_path_on_loopback() {
        let config = rendered();
        let mut ports = Vec::new();
        for tag in ["se-reality", "se-xhttp", "se-awg", "nl-xhttp"] {
            let socks = inbound(&config, &format!("socks-{tag}"));
            assert_eq!(socks["protocol"], "socks");
            assert_eq!(socks["listen"], "127.0.0.1");
            let port = socks["port"].as_u64().unwrap();
            assert!(!ports.contains(&port), "порты SOCKS должны быть уникальны");
            ports.push(port);
            // Тестовый SOCKS принудительно маршрутизируется своим путём.
            let index = rule_index(&config, |rule| {
                has_str(&rule["inboundTag"], &format!("socks-{tag}"))
            });
            assert_eq!(rules(&config)[index]["outboundTag"], tag);
        }
        assert_eq!(ports.len(), 4);
    }

    #[test]
    fn api_services_include_routing_for_override() {
        let config = render_value(&sample_state(), &sample_lists()).unwrap();
        assert!(has_str(&config["api"]["services"], "RoutingService"));
    }

    #[test]
    fn probe_plan_ports_match_rendered_socks_inbounds() {
        let state = sample_state();
        let plan = probe_plan(&state).unwrap();
        let config = render_value(&state, &sample_lists()).unwrap();
        for (expected, path) in (SOCKS_PORT_BASE..).zip(plan.iter()) {
            let inbound = inbound(&config, &format!("socks-{}", path.tag));
            assert_eq!(inbound["port"], expected);
            assert_eq!(path.socks_port, expected);
        }
    }

    #[test]
    fn path_order_reorders_selectors_and_probe_ports() {
        let mut state = sample_state();
        state.exits[0].path_order = Some(vec![PathKind::Awg, PathKind::Xhttp, PathKind::Reality]);
        state.validate().unwrap();
        let config = render_value(&state, &sample_lists()).unwrap();
        let balancers = config["routing"]["balancers"].as_array().unwrap();
        let bal_se = balancers.iter().find(|b| b["tag"] == "bal-se").unwrap();
        assert_eq!(
            bal_se["selector"],
            json!(["se-awg", "se-xhttp", "se-reality"])
        );
        let plan = probe_plan(&state).unwrap();
        assert_eq!(plan[0].tag, "se-awg");
        assert_eq!(plan[0].socks_port, SOCKS_PORT_BASE);
        // Порт awg-пути в рендере совпадает с планом.
        let inbound = inbound(&config, "socks-se-awg");
        assert_eq!(inbound["port"], SOCKS_PORT_BASE);
    }

    #[test]
    fn next_socks_port_guards_tproxy_and_u16_range() {
        assert_eq!(next_socks_port(SOCKS_PORT_BASE).unwrap(), 10801);
        // Порт tproxy занят: следующий SOCKS после 12344 — понятная ошибка.
        assert!(matches!(
            next_socks_port(TPROXY_PORT - 1),
            Err(RenderError::SocksPortConflict(port)) if port == TPROXY_PORT
        ));
        // Выход за верхнюю границу u16 — тоже ошибка, не переполнение.
        assert!(matches!(
            next_socks_port(u16::MAX),
            Err(RenderError::SocksPortExhausted(port)) if port == u16::MAX
        ));
    }

    #[test]
    fn too_many_paths_fail_with_clear_socks_port_error() {
        let mut state = sample_state();
        let template = state.exits[0].clone();
        state.exits.clear();
        state.pins.clear();
        // По одному reality-пути на выход: порты SOCKS заполняются с 10800
        // до служебного 12345.
        for index in 0..(TPROXY_PORT - SOCKS_PORT_BASE) {
            let mut exit = template.clone();
            exit.name = format!("e{index}");
            exit.fwmark = 0x100 + u32::from(index);
            exit.xhttp = None;
            exit.awg = None;
            state.exits.push(exit);
        }
        let error = render_value(&state, &sample_lists()).unwrap_err();
        assert!(matches!(
            error,
            RenderError::SocksPortConflict(port) if port == TPROXY_PORT
        ));
    }

    #[test]
    fn access_log_on_by_default_with_warning_level() {
        let config = rendered();
        assert_eq!(config["log"]["loglevel"], "warning");
        assert_eq!(
            config["log"]["access"],
            crate::state::DEFAULT_ACCESS_LOG_PATH
        );
        // ротация делается через API логгера — сервис обязан быть в api.services
        assert!(has_str(&config["api"]["services"], "LoggerService"));
    }

    #[test]
    fn access_log_path_comes_from_state() {
        let mut state = sample_state();
        state.panel.access_log.path = std::path::PathBuf::from("/tmp/vpn-chain-a.log");
        let config = render_value(&state, &sample_lists()).unwrap();
        assert_eq!(config["log"]["access"], "/tmp/vpn-chain-a.log");
        assert_eq!(config["log"]["loglevel"], "warning");
    }

    #[test]
    fn access_log_disabled_emits_no_access_key() {
        let mut state = sample_state();
        state.panel.access_log.enabled = false;
        let config = render_value(&state, &sample_lists()).unwrap();
        assert!(config["log"]["access"].is_null());
        assert_eq!(config["log"]["loglevel"], "warning");
    }

    #[test]
    fn api_and_stats_present() {
        let config = rendered();
        assert_eq!(config["api"]["tag"], "api");
        assert!(has_str(&config["api"]["services"], "StatsService"));
        assert!(config["stats"].is_object());
        assert_eq!(config["policy"]["levels"]["0"]["statsUserUplink"], true);
        assert_eq!(config["policy"]["levels"]["0"]["statsUserDownlink"], true);
        // онлайн-карта устройств включена: иначе statsonlineiplist отдаёт {}
        assert_eq!(config["policy"]["levels"]["0"]["statsUserOnline"], true);
        let api = inbound(&config, "api");
        assert_eq!(api["listen"], "127.0.0.1");
        let index = rule_index(&config, |rule| has_str(&rule["inboundTag"], "api"));
        assert_eq!(rules(&config)[index]["outboundTag"], "api");
    }

    // 4.3 Роутинг и балансировка.

    #[test]
    fn routing_order_private_pins_ru_lists_default() {
        let config = rendered();
        let private = rule_index(&config, |r| has_str(&r["ip"], "geoip:private"));
        let pin = rule_index(&config, |r| has_str(&r["domain"], "pinned.example.org"));
        let ru_domain = rule_index(&config, |r| has_str(&r["domain"], "geosite:category-ru"));
        let ru_ip = rule_index(&config, |r| has_str(&r["ip"], "geoip:ru"));
        let blocked = rule_index(&config, |r| has_str(&r["domain"], "blocked.example.net"));
        let blocked_ip = rule_index(&config, |r| has_str(&r["ip"], "203.0.113.0/24"));
        let custom_direct = rule_index(&config, |r| has_str(&r["domain"], "direct.example.org"));
        // DNS-правило тоже имеет network=tcp,udp; default — только без inboundTag.
        let default = rule_index(&config, |r| {
            r["network"] == "tcp,udp" && r["inboundTag"].is_null()
        });
        assert!(
            private < pin
                && pin < ru_domain
                && ru_domain < ru_ip
                && ru_ip < blocked
                && blocked < blocked_ip
                && blocked_ip < custom_direct
                && custom_direct < default,
            "порядок правил: private={private} pin={pin} ru_domain={ru_domain} \
             ru_ip={ru_ip} blocked={blocked} blocked_ip={blocked_ip} \
             custom_direct={custom_direct} default={default}"
        );
        assert_eq!(&rules(&config)[default], rules(&config).last().unwrap());
    }

    #[test]
    fn ru_rule_covers_suffixes_and_outside_list() {
        let config = rendered();
        let index = rule_index(&config, |r| has_str(&r["domain"], "geosite:category-ru"));
        let rule = &rules(&config)[index];
        for entry in [
            "domain:ru",
            "domain:su",
            "domain:xn--p1ai",
            "ru-service.example.net",
        ] {
            assert!(has_str(&rule["domain"], entry), "нет {entry} в RU-правиле");
        }
        assert_eq!(rule["outboundTag"], "direct");
        let ip_index = rule_index(&config, |r| has_str(&r["ip"], "geoip:ru"));
        assert!(has_str(&rules(&config)[ip_index]["ip"], "198.51.100.0/24"));
    }

    #[test]
    fn ru_domain_wins_over_blocked_list() {
        let mut lists = sample_lists();
        // Один и тот же домен в RU-списке и в заблокированных.
        lists.ru_domains.push("dual.example.net".to_string());
        lists.blocked_domains.push("dual.example.net".to_string());
        let config = render_value(&sample_state(), &lists).unwrap();
        let ru = rule_index(&config, |r| has_str(&r["domain"], "dual.example.net"));
        let blocked = rule_index(&config, |r| has_str(&r["domain"], "blocked.example.net"));
        assert!(ru < blocked, "RU-правило должно срабатывать раньше списков");
        assert_eq!(rules(&config)[ru]["outboundTag"], "direct");
    }

    /// tproxy-инбаунд и правила по нему — только при настроенном AWG-входе:
    /// иначе рендер создаёт публичный dokodemo-door-слушатель без аутентификации.
    #[test]
    fn tproxy_inbound_only_with_awg_entrance() {
        let with = rendered();
        assert!(
            has_inbound(&with, "awg-tproxy"),
            "с AWG-входом инбаунд нужен"
        );
        assert!(
            rules(&with)
                .iter()
                .any(|r| r["inboundTag"] == json!(["awg-tproxy"])),
            "правила по tproxy-инбаунду нужны"
        );

        let mut state = sample_state();
        state.entrance.awg = None;
        // без входа пользователям некуда выделять туннельные адреса
        state.users.clear();
        let without = render_value(&state, &sample_lists()).unwrap();
        assert!(
            !has_inbound(&without, "awg-tproxy"),
            "без AWG-входа tproxy-слушатель рендериться не должен"
        );
        assert!(
            !rules(&without)
                .iter()
                .any(|r| r["inboundTag"] == json!(["awg-tproxy"])),
            "правила по несуществующему инбаунду"
        );
        // остальной конфиг не пострадал
        assert!(has_inbound(&without, "reality-in"));
        assert!(has_inbound(&without, "api"));
        // детерминированность ветки без AWG-входа
        assert_eq!(
            render(&state, &sample_lists()).unwrap(),
            render(&state, &sample_lists()).unwrap()
        );
    }

    #[test]
    fn pins_route_to_exit_balancer() {
        let config = rendered();
        let index = rule_index(&config, |r| has_str(&r["domain"], "pinned.example.org"));
        assert_eq!(rules(&config)[index]["balancerTag"], "bal-se");
        // ruleTag: по нему пин снимается живьём (`xray api rmrules pin:…`)
        assert_eq!(rules(&config)[index]["ruleTag"], "pin:pinned.example.org");
    }

    #[test]
    fn balancers_least_ping_with_fallbacks() {
        let config = rendered();
        let balancers = config["routing"]["balancers"].as_array().unwrap();
        let bal_se = balancers.iter().find(|b| b["tag"] == "bal-se").unwrap();
        assert_eq!(bal_se["strategy"]["type"], "leastPing");
        assert_eq!(
            bal_se["selector"],
            json!(["se-reality", "se-xhttp", "se-awg"])
        );
        // Строгий пин: fallback не уводит на другие выходы.
        assert_eq!(bal_se["fallbackTag"], "block");
        let bal_auto = balancers.iter().find(|b| b["tag"] == "bal-auto").unwrap();
        assert_eq!(bal_auto["strategy"]["type"], "leastPing");
        assert_eq!(
            bal_auto["selector"],
            json!(["se-reality", "se-xhttp", "se-awg", "nl-xhttp"])
        );
        assert_eq!(bal_auto["fallbackTag"], "direct");
    }

    #[test]
    fn force_limits_balancer_but_not_probes() {
        let mut state = sample_state();
        state.exits[0].force = ForceMode::Xhttp;
        let config = render_value(&state, &sample_lists()).unwrap();
        let balancers = config["routing"]["balancers"].as_array().unwrap();
        let bal_se = balancers.iter().find(|b| b["tag"] == "bal-se").unwrap();
        assert_eq!(bal_se["selector"], json!(["se-xhttp"]));
        let bal_auto = balancers.iter().find(|b| b["tag"] == "bal-auto").unwrap();
        assert_eq!(bal_auto["selector"], json!(["se-xhttp", "nl-xhttp"]));
        // Проба покрывает все пути, включая не выбранные force.
        let subjects = &config["burstObservatory"]["subjectSelector"];
        for tag in ["se-reality", "se-xhttp", "se-awg", "nl-xhttp"] {
            assert!(has_str(subjects, tag));
        }
    }

    #[test]
    fn default_route_balancer_and_direct() {
        let config = rendered();
        let default = rules(&config).last().unwrap();
        assert_eq!(default["balancerTag"], "bal-auto");

        let mut state = sample_state();
        state.default_route = DefaultRoute::Direct;
        let config = render_value(&state, &sample_lists()).unwrap();
        let default = rules(&config).last().unwrap();
        assert_eq!(default["outboundTag"], "direct");
        assert!(default["balancerTag"].is_null());
    }

    #[test]
    fn custom_blocked_joins_blocked_rule() {
        let config = rendered();
        let index = rule_index(&config, |r| has_str(&r["domain"], "blocked.example.org"));
        let rule = &rules(&config)[index];
        assert!(has_str(&rule["domain"], "blocked.example.net"));
        assert_eq!(rule["balancerTag"], "bal-auto");
    }

    // 4.4 burstObservatory.
    #[test]
    fn burst_observatory_covers_all_paths_with_state_params() {
        let config = rendered();
        let observatory = &config["burstObservatory"];
        let subjects = &observatory["subjectSelector"];
        for tag in ["se-reality", "se-xhttp", "se-awg", "nl-xhttp"] {
            assert!(has_str(subjects, tag), "проба не покрывает {tag}");
        }
        let ping = &observatory["pingConfig"];
        assert_eq!(ping["interval"], "30s");
        assert_eq!(ping["sampling"], 3);
        assert_eq!(ping["timeout"], "10s");
        // GET-проба с телом 64 КБ ловит заморозку (грабля 1).
        assert_eq!(
            ping["destination"],
            "https://speed.cloudflare.com/__down?bytes=65536"
        );
    }

    // 4.5 QUIC-блок, DNS, RU-егресс.

    #[test]
    fn quic_blocked_from_awg_inbound() {
        let config = rendered();
        let index = rule_index(&config, |r| {
            has_str(&r["inboundTag"], "awg-tproxy") && r["port"] == 443
        });
        let rule = &rules(&config)[index];
        assert_eq!(rule["network"], "udp");
        assert_eq!(rule["outboundTag"], "block");
    }

    #[test]
    fn peer_dns_hijacked_to_dns_module() {
        let config = rendered();
        let index = rule_index(&config, |r| {
            has_str(&r["inboundTag"], "awg-tproxy") && r["port"] == 53
        });
        let rule = &rules(&config)[index];
        // TCP/53 тоже перехватывается: udp-only ломал резолв по TCP (D4).
        assert_eq!(rule["network"], "tcp,udp");
        assert_eq!(rule["outboundTag"], "dns-out");
        assert_eq!(outbound(&config, "dns-out")["protocol"], "dns");
    }

    #[test]
    fn dns_uses_ru_resolver() {
        let config = rendered();
        assert_eq!(config["dns"]["servers"], json!(["77.88.8.8"]));
    }

    #[test]
    fn send_through_only_when_ru_egress_ip_set() {
        let config = rendered();
        assert!(outbound(&config, "direct")["sendThrough"].is_null());

        let mut state = sample_state();
        state.entrance.ru_egress_ip = Some("192.0.2.10".parse().unwrap());
        let config = render_value(&state, &sample_lists()).unwrap();
        assert_eq!(outbound(&config, "direct")["sendThrough"], "192.0.2.10");
    }

    // 4.6 Детерминированность.

    #[test]
    fn two_renders_are_byte_identical() {
        let state = sample_state();
        let lists = sample_lists();
        let first = render(&state, &lists).unwrap();
        let second = render(&state, &lists).unwrap();
        assert_eq!(first, second);
        assert!(first.ends_with('\n'));
    }

    #[test]
    fn list_order_does_not_affect_render() {
        let mut shuffled = sample_lists();
        shuffled
            .blocked_domains
            .push("a-blocked.example.net".to_string());
        shuffled
            .blocked_domains
            .push("a-blocked.example.net".to_string());
        let mut canonical = sample_lists();
        canonical
            .blocked_domains
            .push("a-blocked.example.net".to_string());
        canonical.blocked_domains.reverse();
        canonical.ru_domains.reverse();
        let first = render(&sample_state(), &shuffled).unwrap();
        let second = render(&sample_state(), &canonical).unwrap();
        assert_eq!(first, second);
    }

    #[test]
    fn invalid_state_is_rejected() {
        let mut state = sample_state();
        state.pins.push(Pin {
            domain: "orphan.example.org".to_string(),
            exit: "missing".to_string(),
        });
        let error = render(&state, &sample_lists()).unwrap_err();
        assert!(matches!(
            error,
            RenderError::InvalidState(StateError::PinTargetMissing(_))
        ));
    }

    #[test]
    fn fwmark_below_base_is_rejected_by_render() {
        let mut state = sample_state();
        state.exits[0].fwmark = 100;
        let error = render(&state, &sample_lists()).unwrap_err();
        assert!(matches!(
            error,
            RenderError::InvalidState(StateError::FwmarkBelowBase(100))
        ));
    }

    #[test]
    fn no_exits_renders_without_balancers_and_observatory() {
        let mut state = sample_state();
        state.exits.clear();
        state.pins.clear();
        let config = render_value(&state, &sample_lists()).unwrap();
        assert!(config["routing"]["balancers"]
            .as_array()
            .unwrap()
            .is_empty());
        assert!(config["burstObservatory"].is_null());
        // Заблокированные и default при пустом bal-auto эквивалентны fallback.
        let blocked = rule_index(&config, |r| has_str(&r["domain"], "blocked.example.net"));
        assert_eq!(rules(&config)[blocked]["outboundTag"], "direct");
        assert_eq!(rules(&config).last().unwrap()["outboundTag"], "direct");
    }
}

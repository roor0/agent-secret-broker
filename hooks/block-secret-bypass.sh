#!/usr/bin/env bash
# Claude Code PreToolUse hook (Bash): steer agents off paths that decrypt a whole
# vault or touch a master key, so every secret goes through agent-secret-broker.
#
# Extra rules: $AGENT_SECRET_BROKER_HOOK_RULES, else ~/.config/agent-secret-broker/hook-rules.
# One rule per line, "REGEX<TAB>REASON"; {cmd} in REGEX matches the start of a
# command (see at_cmd). Blank lines and lines starting with # are skipped.
set -euo pipefail

cmd="$(jq -r '.tool_input.command // empty')"
[[ -z "$cmd" ]] && exit 0

# Only where the tool is the command being run, so mentions inside strings pass.
# Backtick substitution is deliberately not a command position: markdown in
# commit messages and PR bodies uses backticks constantly.
assign='[A-Za-z_][A-Za-z0-9_]*=[^[:space:]]*'
dir='([^[:space:];&|]*/)?'
sp='[[:space:]]+' arg='[[:space:]]+[^[:space:]]+' flag='-[^[:space:]]*'
wrapper="${dir}(sudo($sp(-[ugCDhpRrTtU]$arg|$flag))*"
wrapper+="|env($sp(-[uCP]$arg|$flag))*"
wrapper+="|xargs($sp(-[adEIJLnPRs]$arg|$flag))*"
wrapper+="|nice($sp(-n$arg|$flag))*"
wrapper+="|timeout($sp(-[ks]$arg|$flag))*$arg"
wrapper+="|(exec|command|nohup|time)($sp$flag)*"
wrapper+="|rtk(${sp}proxy)?)"
prefixes="(($assign|$wrapper)$sp)*$dir"
shell="((ba|z|da|k)?sh$sp(([-+][oO]|--rcfile|--init-file)$arg$sp|$flag$sp)*-[A-Za-z]*c$sp|env$sp($flag$sp)*-S[[:space:]]*|eval$sp)"
at_cmd="(^|[;&|(]|\\\$\\()[[:space:]]*$prefixes($shell\\\$?[\\\\]?[\"']?[[:space:]]*$prefixes)*"
decrypt='(-d|--decrypt|decrypt|edit|exec-env|exec-file)'
reason=""
if grep -qE "${at_cmd}sops$sp(([^;&|]*[[:space:]])?$decrypt([[:space:]]|\$)|([^;&|)]*[[:space:]])?$decrypt[\"')\\\\])" <<<"$cmd"; then
  reason="sops decrypt prints every secret in the vault"
elif grep -qE '\$\{?SOPS_AGE_KEY|/Library/(AgentSecretBroker|AgentSecrets)/(key|state)|sops/age/keys\.txt' <<<"$cmd"; then
  reason="that touches a master decryption key"
fi

rules="${AGENT_SECRET_BROKER_HOOK_RULES:-$HOME/.config/agent-secret-broker/hook-rules}"
if [[ -z "$reason" && -f "$rules" ]]; then
  while IFS=$'\t' read -r re why; do
    [[ -z "$re" || "$re" == \#* ]] && continue
    # Not ${re//\{cmd\}/$at_cmd}: bash 5.2 expands & in the replacement, and
    # quoting it to stop that breaks bash 3.2, which macOS ships.
    pat="" rest="$re"
    while [[ "$rest" == *"{cmd}"* ]]; do
      pat+="${rest%%\{cmd\}*}$at_cmd"
      rest="${rest#*\{cmd\}}"
    done
    if grep -qE "$pat$rest" <<<"$cmd"; then
      reason="${why:-matched a rule in $rules}"
      break
    fi
  done <"$rules"
fi
[[ -z "$reason" ]] && exit 0

# The predecessor CLI, agent-secrets, takes the same subcommands; name whichever is installed.
cli=agent-secret-broker
command -v agent-secret-broker >/dev/null 2>&1 || ! command -v agent-secrets >/dev/null 2>&1 || cli=agent-secrets

jq -n --arg r "Blocked: $reason. Use $cli instead: \`$cli keys\` to find the key name, then \`$cli exec VAR=<key> --reason \"<why>\" -- <cmd>\` (or \`$cli get <key> --reason ...\` if you must see it, which marks it for rotation)." \
  '{hookSpecificOutput: {hookEventName: "PreToolUse", permissionDecision: "deny", permissionDecisionReason: $r}}'

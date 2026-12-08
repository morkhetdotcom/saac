#!/bin/sh
set -eu
umask 077
rules_mode=$1
shift

mkdir -p -m 700 "$HOME"
export CODEX_HOME="$HOME/.codex"
[ ! -L "$CODEX_HOME" ]
mkdir -p -m 700 "$CODEX_HOME"
chmod 700 "$CODEX_HOME"
ln -sfnT /instructions/AGENTS.md "$CODEX_HOME/AGENTS.md"
[ ! -L "$HOME/.agents" ]
skills="$HOME/.agents/skills"
registry_skills=/instructions/skills
if [ -d "$registry_skills" ]; then
    mkdir -p -m 700 "$HOME/.agents"
    if [ "$(readlink "$skills" 2>/dev/null || :)" = "$registry_skills" ]; then
        :
    elif [ -e "$skills" ] || [ -L "$skills" ]; then
        printf 'SAAC cannot enable registry skills: %s already exists. Move the local skills or select another home.\n' "$skills" >&2
        exit 1
    else
        ln -sT "$registry_skills" "$skills"
    fi
elif [ "$(readlink "$skills" 2>/dev/null || :)" = "$registry_skills" ]; then
    rm "$skills"
fi
case "$rules_mode" in
    default) ;;
    static)
        [ -d "$CODEX_HOME/rules" ] && [ ! -w "$CODEX_HOME/rules" ] || {
            printf 'SAAC expected a read-only Codex rules mount.\n' >&2
            exit 1
        }
        ;;
    mutable)
        [ ! -L "$CODEX_HOME/rules" ]
        mkdir -p "$CODEX_HOME/rules"
        seed=/instructions/codex-rules/default.rules
        marker="$CODEX_HOME/.saac-rules-initialized"
        if [ -f "$seed" ] && [ ! -e "$marker" ]; then
            if [ -z "$(ls -A "$CODEX_HOME/rules")" ]; then
                codex execpolicy check --rules "$seed" -- true >/dev/null
                install -m 0600 "$seed" "$CODEX_HOME/rules/default.rules"
            fi
            : > "$marker"
        fi
        ;;
    *) printf 'Unsupported Codex rules mode.\n' >&2; exit 1 ;;
esac
if [ "$rules_mode" = static ] && [ -f "$CODEX_HOME/rules/default.rules" ]; then
    codex execpolicy check --rules "$CODEX_HOME/rules/default.rules" -- true >/dev/null
fi
if [ "$#" -gt 0 ]; then
    /usr/local/bin/saac-egress forward "$1" &
fi

: > /tmp/saac-codex-ready
if status=$(codex -c 'cli_auth_credentials_store="file"' login status 2>&1) &&
   [ "$status" = 'Logged in using ChatGPT' ]; then
    printf 'SAAC Codex is ready with the saved ChatGPT login. Press Enter to open the session.\n'
    IFS= read -r _
else
    printf 'SAAC Codex is ready. Press Enter to begin ChatGPT device login.\n'
    IFS= read -r _
    codex -c 'cli_auth_credentials_store="file"' login --device-auth
fi
printf 'SAAC opening interactive Codex session.\n'
exec codex --cd /workspace --no-alt-screen --sandbox danger-full-access --ask-for-approval never \
    -c 'cli_auth_credentials_store="file"' -c 'check_for_update_on_startup=false' -c 'web_search="disabled"'

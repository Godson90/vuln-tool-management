#!/usr/bin/env bash
# Package + version a Nessus Agent for Linux deployment.
#
# Wraps the vendor .rpm/.deb with a linking manifest and records a version-controlled entry
# so every endpoint's agent version is traceable. Publishes to the internal artifact repo.
#
# Usage: build_nessus_agent_pkg.sh <NessusAgent.rpm/.deb> <linking_key> <agent_group>
set -euo pipefail

AGENT_PKG="${1:?path to NessusAgent package required}"
LINKING_KEY="${2:?Tenable linking key required}"
AGENT_GROUP="${3:?agent group (region) required}"

VERSION="$(basename "$AGENT_PKG" | grep -oE '[0-9]+(\.[0-9]+)+' | head -1 || echo unknown)"
OUT_DIR="dist/nessus-agent/${VERSION}"
mkdir -p "$OUT_DIR"

cat > "$OUT_DIR/manifest.json" <<EOF
{
  "platform": "linux",
  "agent": "nessus-agent",
  "version": "${VERSION}",
  "agent_group": "${AGENT_GROUP}",
  "source_sha256": "$(sha256sum "$AGENT_PKG" | cut -d' ' -f1)"
}
EOF

cp "$AGENT_PKG" "$OUT_DIR/"

# Link command endpoints run after install (linking key injected from Vault at deploy time):
cat > "$OUT_DIR/link.sh" <<EOF
#!/usr/bin/env bash
set -euo pipefail
/opt/nessus_agent/sbin/nessuscli agent link \\
  --key=${LINKING_KEY} --groups="${AGENT_GROUP}" \\
  --host=cloud.tenable.com --port=443
/bin/systemctl enable --now nessusagent
EOF
chmod +x "$OUT_DIR/link.sh"

echo "Packaged Nessus Agent ${VERSION} -> ${OUT_DIR}"
echo "TODO: sign manifest, push to Artifactory, commit manifest.json to the agent-manifest repo."

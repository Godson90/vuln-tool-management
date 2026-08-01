#!/usr/bin/env bash
# Package + version a Qualys Cloud Agent for Linux deployment.
#
# Wraps the vendor .rpm/.deb with an activation manifest and records a version-controlled
# entry so every endpoint's agent version is traceable (JD: "manifest version control for
# endpoint security tooling"). Publishes to the internal artifact repo.
#
# Usage: build_cloud_agent_pkg.sh <agent_rpm_or_deb> <activation_id> <customer_id>
set -euo pipefail

AGENT_PKG="${1:?path to QualysCloudAgent.rpm/.deb required}"
ACTIVATION_ID="${2:?ActivationId required}"
CUSTOMER_ID="${3:?CustomerId required}"

VERSION="$(basename "$AGENT_PKG" | grep -oE '[0-9]+(\.[0-9]+)+' | head -1 || echo unknown)"
OUT_DIR="dist/qualys-cloud-agent/${VERSION}"
mkdir -p "$OUT_DIR"

# Manifest = the auditable record of what shipped. Checked into git alongside a signed hash.
cat > "$OUT_DIR/manifest.json" <<EOF
{
  "platform": "linux",
  "agent": "qualys-cloud-agent",
  "version": "${VERSION}",
  "activation_id": "${ACTIVATION_ID}",
  "customer_id": "${CUSTOMER_ID}",
  "source_sha256": "$(sha256sum "$AGENT_PKG" | cut -d' ' -f1)"
}
EOF

cp "$AGENT_PKG" "$OUT_DIR/"

# Post-install activation command endpoints run after install (baked into config mgmt):
cat > "$OUT_DIR/activate.sh" <<EOF
#!/usr/bin/env bash
set -euo pipefail
/usr/local/qualys/cloud-agent/bin/qualys-cloud-agent.sh \\
  ActivationId=${ACTIVATION_ID} CustomerId=${CUSTOMER_ID}
EOF
chmod +x "$OUT_DIR/activate.sh"

echo "Packaged Qualys Cloud Agent ${VERSION} -> ${OUT_DIR}"
echo "TODO: sign manifest, push to Artifactory, commit manifest.json to the agent-manifest repo."

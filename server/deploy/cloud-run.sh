#!/usr/bin/env bash
# Deploys the vault verifier to Google Cloud Run, with its keys in Secret Manager.
# Run it yourself, from the server/ folder, after `gcloud auth login`. It creates paid resources
# (Cloud Run's free tier covers a small app: about 2 million requests a month).
#
#   PROJECT=my-project ALLOWED_SIGNATURES=<sha256 hex of your release signing cert> deploy/cloud-run.sh
#
# Optional: REGION (default asia-south1, Mumbai), PLAY_INTEGRITY=on (after linking the project in
# Play Console, see README), SERVICE (default vault-verifier).
# Run again to deploy a new version: existing keys are kept.
set -euo pipefail
cd "$(dirname "$0")/.."

: "${PROJECT:?Set PROJECT to your Google Cloud project ID}"
: "${ALLOWED_SIGNATURES:?Set ALLOWED_SIGNATURES (see README: Get your signing certificate digest)}"
REGION="${REGION:-asia-south1}"
SERVICE="${SERVICE:-vault-verifier}"
PLAY_INTEGRITY="${PLAY_INTEGRITY:-off}"
SA="$SERVICE@$PROJECT.iam.gserviceaccount.com"
gc() { gcloud --project "$PROJECT" "$@"; }

echo "== APIs"
gc services enable run.googleapis.com cloudbuild.googleapis.com artifactregistry.googleapis.com \
  secretmanager.googleapis.com playintegrity.googleapis.com

echo "== Service account (the server runs as this; it can read its own secrets and nothing else)"
gc iam service-accounts describe "$SA" >/dev/null 2>&1 ||
  gc iam service-accounts create "$SERVICE" --display-name "Vault verifier"

echo "== Keys (made once, on this computer, then only kept in Secret Manager)"
if ! gc secrets describe vault-signing-key >/dev/null 2>&1; then
  ./gradlew --no-daemon -q installDist
  KEYS="$(build/install/vault-verifier/bin/vault-verifier keygen)"
  for pair in "vault-signing-key:SIGNING_KEY" "vault-signing-public-key:SIGNING_PUBLIC_KEY" "vault-challenge-key:CHALLENGE_KEY"; do
    name="${pair%%:*}"; var="${pair##*:}"
    printf '%s' "$KEYS" | sed -n "s/^$var=//p" | tr -d '\n' |
      gc secrets create "$name" --replication-policy automatic --data-file=-
  done
  unset KEYS
fi
for name in vault-signing-key vault-signing-public-key vault-challenge-key; do
  gc secrets add-iam-policy-binding "$name" --member "serviceAccount:$SA" \
    --role roles/secretmanager.secretAccessor >/dev/null
done

echo "== Deploy (builds server/Dockerfile with Cloud Build)"
# max-instances 1: one-time challenges are remembered per instance, so one instance makes replay
# protection exact. One instance easily handles a daily check per phone for a large user base.
gc run deploy "$SERVICE" --source . --region "$REGION" --service-account "$SA" \
  --allow-unauthenticated --max-instances 1 --concurrency 80 --memory 512Mi --cpu 1 \
  --set-secrets "SIGNING_KEY=vault-signing-key:latest,SIGNING_PUBLIC_KEY=vault-signing-public-key:latest,CHALLENGE_KEY=vault-challenge-key:latest" \
  --set-env-vars "^@^ALLOWED_SIGNATURES=$ALLOWED_SIGNATURES@PLAY_INTEGRITY=$PLAY_INTEGRITY"

URL="$(gc run services describe "$SERVICE" --region "$REGION" --format 'value(status.url)')"
PUB="$(gc secrets versions access latest --secret vault-signing-public-key)"
curl -fsS "$URL/healthz" >/dev/null && echo "Server is up: $URL"
cat <<EOF

Put these in ~/.gradle/gradle.properties (not in the project), then build the app:
verifierUrl=$URL
verifierPublicKey=$PUB
playCloudProject=$(gc projects describe "$PROJECT" --format 'value(projectNumber)')
EOF

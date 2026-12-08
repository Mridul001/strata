#!/usr/bin/env bash
# One-time GCP setup for Strata in a staging project. Run in Cloud Shell (or any shell with gcloud)
# by someone who may create service accounts and grant IAM roles in the project.
# Every role granted here is read-only.
set -euo pipefail

PROJECT_ID="CHANGE_ME_PROJECT_ID"      # gcloud projects list
REGION="CHANGE_ME_REGION"              # e.g. europe-west1, for the image registry
CLUSTER="CHANGE_ME_CLUSTER_NAME"       # gcloud container clusters list --project "$PROJECT_ID"
LOCATION="CHANGE_ME_LOCATION"          # the LOCATION column of that same command
GSA="strata-reader@${PROJECT_ID}.iam.gserviceaccount.com"

gcloud config set project "$PROJECT_ID"

# 1. APIs Strata reads from
gcloud services enable cloudasset.googleapis.com dns.googleapis.com artifactregistry.googleapis.com cloudbuild.googleapis.com

# 2. A Google service account that only reads
gcloud iam service-accounts create strata-reader --display-name "Strata (read-only)" || true
gcloud projects add-iam-policy-binding "$PROJECT_ID" --member "serviceAccount:${GSA}" --role roles/cloudasset.viewer --condition=None
gcloud projects add-iam-policy-binding "$PROJECT_ID" --member "serviceAccount:${GSA}" --role roles/dns.reader --condition=None
# Auto mode only (AUTO_MODE=true bash gcp-setup.sh): read clusters through Google IAM instead of the in-cluster
# ClusterRole. roles/container.viewer reads Kubernetes objects but has no container.secrets.* permission.
if [ "${AUTO_MODE:-false}" = "true" ]; then
  gcloud projects add-iam-policy-binding "$PROJECT_ID" --member "serviceAccount:${GSA}" --role roles/container.viewer --condition=None
fi

# 3. Let the Kubernetes ServiceAccount strata/strata act as that Google account (Workload Identity).
#    The cluster must have Workload Identity enabled:
#    gcloud container clusters describe "$CLUSTER" --location "$LOCATION" --format 'value(workloadIdentityConfig.workloadPool)'
gcloud iam service-accounts add-iam-policy-binding "$GSA" \
  --role roles/iam.workloadIdentityUser \
  --member "serviceAccount:${PROJECT_ID}.svc.id.goog[strata/strata]"

# 4. Build the image into Artifact Registry
gcloud artifacts repositories create strata --repository-format docker --location "$REGION" || true
gcloud builds submit --tag "${REGION}-docker.pkg.dev/${PROJECT_ID}/strata/strata:0.1.0" .

# 5. Cluster credentials for the person applying the manifests
gcloud container clusters get-credentials "$CLUSTER" --location "$LOCATION"
echo "Done. Next: create the token Secret and run: kubectl apply -k deploy/staging (see docs/RUNBOOK.md)"

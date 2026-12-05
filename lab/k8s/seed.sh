#!/bin/sh
# Seeds the lab cluster from inside the lab network, then prints a read-only
# kubeconfig for the collector on stdout. Everything else goes to stderr.
# Keys are generated here, loaded into the cluster and deleted; none leave
# this container.
set -eu
exec 3>&1 1>&2

sed 's#https://127.0.0.1:6443#https://k3s:6443#' /shared/kubeconfig.yaml > /tmp/admin.yaml
export KUBECONFIG=/tmp/admin.yaml

kubectl apply -f /seed/cert-manager.crds.yaml
kubectl wait --for=condition=Established --timeout=60s \
  crd/certificates.cert-manager.io crd/clusterissuers.cert-manager.io crd/issuers.cert-manager.io

for ns in shop cert-manager pqc-system; do
  kubectl create namespace "$ns" --dry-run=client -o yaml | kubectl apply -f -
done

mkdir -p /tmp/pki
cd /tmp/pki
openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.crt -days 3650 -subj "/CN=lab-ca"
openssl req -newkey rsa:2048 -nodes -keyout leaf.key -out leaf.csr -subj "/CN=shop.lab"
openssl x509 -req -in leaf.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out leaf.crt -days 3650
kubectl -n shop create secret tls shop-tls --cert leaf.crt --key leaf.key \
  --dry-run=client -o yaml | kubectl apply -f -
kubectl -n cert-manager create secret tls lab-ca-keypair --cert ca.crt --key ca.key \
  --dry-run=client -o yaml | kubectl apply -f -
cd /
rm -rf /tmp/pki

kubectl apply -f /seed/manifests.yaml

TOKEN=$(kubectl -n pqc-system create token pqc-discovery --duration=24h)
CA=$(kubectl config view --raw -o jsonpath='{.clusters[0].cluster.certificate-authority-data}')

cat >&3 <<EOF
apiVersion: v1
kind: Config
clusters:
  - name: pqc-lab
    cluster:
      server: https://127.0.0.1:16443
      certificate-authority-data: $CA
users:
  - name: pqc-discovery
    user:
      token: $TOKEN
contexts:
  - name: pqc-lab
    context: {cluster: pqc-lab, user: pqc-discovery}
current-context: pqc-lab
EOF

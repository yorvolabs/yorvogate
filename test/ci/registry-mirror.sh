#!/bin/sh
# This runner's Docker fetches Docker Hub's images from Google's mirror of it (mirror.gcr.io): the
# same names and digests, without Docker Hub's pull limit. An image the mirror doesn't have still
# comes from Docker Hub. The daemon's other settings are kept; Docker restarts to read it.
#
#   registry-mirror.sh
set -eu

mirror=https://mirror.gcr.io

sudo python3 -c 'import json, os, sys; p = "/etc/docker/daemon.json"; c = json.load(open(p)) if os.path.exists(p) else {}; m = c.setdefault("registry-mirrors", []); m.count(sys.argv[1]) or m.append(sys.argv[1]); os.makedirs("/etc/docker", exist_ok=True); json.dump(c, open(p, "w"))' "$mirror"
sudo systemctl reset-failed docker.service docker.socket || true
sudo systemctl restart docker || { sudo journalctl -u docker.service --no-pager -n 50; exit 1; }
mirrors=$(docker info --format '{{json .RegistryConfig.Mirrors}}')
case $mirrors in
*"\"$mirror/\""* | *"\"$mirror\""*) echo "Docker Hub through $mirrors" ;;
*) echo "::error::Docker doesn't list $mirror as a mirror: $mirrors"; exit 1 ;;
esac

#!/bin/sh
# The contained sandbox image carries no Caido, and the Docker path cannot run without it. The
# Kubernetes pod sets its own command and never reaches this script.
echo "ERROR: this sandbox image has no Caido and is for the contained Kubernetes path only. Use the standard sandbox image for Docker or local runs." >&2
exit 2

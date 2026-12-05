RUN_TOOLBOX = docker compose run --rm toolbox
RUN_TOOLS   = docker compose run --rm tools
EXPOSE      = docker compose -f docker-compose.yml -f docker-compose.expose.yml

# Settings for expose mode (override on the command line, e.g. make expose EXPOSE_BIND=0.0.0.0)
export EXPOSE_BIND OBSERVER_TLS_PORT OBSERVER_SSH_PORT

.PHONY: up down pull check tools eval clients code cbom all shell tools-shell logs versions clean-certs \
        expose unexpose observer-log observer-cert test-config

# Images: prebuilt from ghcr.io by default; BUILD=1 builds them from images/ instead,
# e.g. after changing a Dockerfile: make up BUILD=1, make tools BUILD=1

# Servers (fast: one small image)
up:
	docker compose up -d $(if $(BUILD),--build)

down:
	docker compose down

# Baseline checker (light toolbox)
check:
	$(RUN_TOOLBOX) python3 /lab/runner/run_checks.py

# Get the tools image (third-party scanners, client stacks): pulled, or built (~10 min)
# with BUILD=1 or when it cannot be pulled
tools:
	$(if $(BUILD),,docker compose --profile tools pull tools ||) docker compose --profile tools build tools

# Update both prebuilt images to the newest published version
pull:
	docker compose --profile tools pull certgen tools

# Score every third-party tool against ground truth -> results/tools-*.md
eval:
	$(RUN_TOOLS) python3 /lab/runner/evaluate_tools.py

# Which client stacks negotiate post-quantum by default -> results/clients-*.md
clients:
	$(RUN_TOOLS) python3 /lab/runner/client_matrix.py

# Source-code scanner vs planted findings -> results/code-*.md
code:
	$(RUN_TOOLS) python3 /lab/runner/evaluate_code.py

# Tools working together: one combined CBOM -> results/cbom-*/
cbom:
	$(RUN_TOOLS) python3 /lab/runner/cbom_pipeline.py

all: check eval clients code cbom

shell:
	$(RUN_TOOLBOX) bash

tools-shell:
	$(RUN_TOOLS) bash

logs:
	docker compose logs --tail=50

versions:
	$(RUN_TOOLBOX) cat /etc/pqc-lab-versions
	$(RUN_TOOLS) cat /etc/pqc-lab-versions

# ---------------------------------------------------------------- testing your own systems
# Let real clients connect to the observers (default: this computer only;
# EXPOSE_BIND=0.0.0.0 lets devices on your network connect)
expose:
	$(EXPOSE) up -d client-observer ssh-observer
	@echo ""
	@echo "TLS observer: https://localhost:$${OBSERVER_TLS_PORT:-8443}/   SSH observer: port $${OBSERVER_SSH_PORT:-2222}"
	@echo "Clients must trust the lab CA: ca/out/ca-ecdsa.crt (or skip verification for the test)"
	@echo "Watch what each client negotiates: make observer-log"

unexpose:
	$(EXPOSE) rm -sf ssh-observer
	docker compose up -d --force-recreate client-observer

observer-log:
	python3 scripts/observer_log.py --follow

# Add the address real devices use to reach this computer to the observer certificate,
# e.g. make observer-cert SANS="IP:192.168.1.20,DNS:mylaptop.local"
observer-cert:
	rm -f ca/out/client-observer.crt ca/out/client-observer.key
	docker compose run --rm -e OBSERVER_SANS="$(SANS)" certgen
	docker compose restart client-observer

# Test your own server config: make test-config CONFIG=/path/to/nginx.conf [TYPE=sshd] [NAME=x] [TOOLS=1]
test-config:
	python3 scripts/test_config.py "$(CONFIG)" $(if $(TYPE),--type $(TYPE)) $(if $(NAME),--name $(NAME)) $(if $(TOOLS),--tools)

# Regenerate the lab PKI on the next "make up"
clean-certs:
	rm -rf ca/out

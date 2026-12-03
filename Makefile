RUN_TOOLBOX = docker compose run --rm toolbox
RUN_TOOLS   = docker compose run --rm tools

.PHONY: up down check tools eval clients code cbom all shell tools-shell logs versions clean-certs

# Servers (fast: one small image)
up:
	docker compose up -d --build

down:
	docker compose down

# Baseline checker (light toolbox)
check:
	$(RUN_TOOLBOX) python3 /lab/runner/run_checks.py

# Build the tools image (third-party scanners, client stacks; first build ~10 min)
tools:
	docker compose --profile tools build tools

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

# Regenerate the lab PKI on the next "make up"
clean-certs:
	rm -rf ca/out

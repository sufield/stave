.PHONY: test demo shell verify check-lab clean building running
COMPOSE = @DOCKER_CLI_HINTS=false docker compose --progress quiet -f lab/compose.yaml

test: ## the unit tests; they need no Docker
	go vet ./...
	go test ./...

# Sets the lab up on a new emulator, finds the problems, prints the fix and
# leaves the lab running. If it ends in any other way, also with Ctrl-C, the
# emulator goes too.
demo: clean building
	$(COMPOSE) run --rm s3 || { code=$$?; $(MAKE) --no-print-directory clean; exit $$code; }

# A shell with the AWS CLI pointed at the emulator.
shell: running
	$(COMPOSE) run --rm --no-deps --entrypoint lab/aws-shell.sh s3

# verify exits 0 for FIXED, 1 for NOT FIXED, 2 for an error, 5 for neither. make
# prints that code, but itself exits 2 for all but 0.
verify: running
	$(COMPOSE) run --rm --no-deps --entrypoint verify s3

# Tests that a snapshot is complete or there is none: on a new emulator it
# refuses each AWS call and cuts the list of buckets off. Every run must stop.
check-lab: clean building
	$(COMPOSE) run --rm --entrypoint check s3; code=$$?; $(MAKE) --no-print-directory clean; exit $$code

# Removes the lab: the emulator and everything in it. The first down also
# closes any open make shell, which would keep the volume in use.
clean:
	$(COMPOSE) down --remove-orphans
	$(COMPOSE) down -v

# Builds both images; what didn't change comes from Docker's cache.
building:
	@docker image inspect s3 s3-emulator >/dev/null 2>&1 || echo "Building the lab, a few minutes the first time..." >&2
	@scripts/build-emulator.sh s3-emulator
	$(COMPOSE) build --quiet s3

running:
	@docker compose -f lab/compose.yaml ps -q --status running emulator | grep -q . || { echo "Run make demo first." >&2; exit 2; }

.PHONY: test demo shell verify clean building running
COMPOSE = @DOCKER_CLI_HINTS=false docker compose --progress quiet -f lab/compose.yaml

test: ## the unit tests; they need no Docker
	go vet ./...
	go test ./...

# Sets the lab up on a new emulator, finds the problem, prints the fix and
# leaves the lab running.
demo: clean building
	$(COMPOSE) run --rm ec2

# A shell with the AWS CLI pointed at the emulator.
shell: running
	$(COMPOSE) run --rm --no-deps --entrypoint lab/aws-shell.sh ec2

# verify exits 0 for FIXED, 1 for NOT FIXED, 2 for an error. make prints that
# code, but itself exits 2 for both 1 and 2.
verify: running
	$(COMPOSE) run --rm --no-deps --entrypoint verify ec2

# Removes the lab: the emulator and everything in it. The first down also
# closes any open make shell, which would keep the volume in use.
clean:
	$(COMPOSE) down --remove-orphans
	$(COMPOSE) down -v

# Builds both images; what didn't change comes from Docker's cache.
building:
	@docker image inspect ec2 ec2-emulator >/dev/null 2>&1 || echo "Building the lab, a few minutes the first time..." >&2
	@scripts/build-emulator.sh ec2-emulator
	$(COMPOSE) build --quiet ec2

running:
	@docker compose -f lab/compose.yaml ps -q --status running emulator | grep -q . || { echo "Run make demo first." >&2; exit 2; }

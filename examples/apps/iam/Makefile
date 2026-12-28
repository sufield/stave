.PHONY: test demo shell verify check-labs clean building running
COMPOSE = @DOCKER_CLI_HINTS=false docker compose --progress quiet -f lab/compose.yaml

test: ## the unit tests; they need no Docker
	go vet ./...
	go test ./...

# Sets one lab up on a new emulator, finds its problems, prints the fix and
# leaves the lab running: lab 4, or make demo LAB=13.
demo: clean building
	$(COMPOSE) run --rm iam $(if $(LAB),-lab '$(LAB)')

# A shell with the AWS CLI pointed at the emulator.
shell: running
	$(COMPOSE) run --rm --no-deps --entrypoint lab/aws-shell.sh iam

# verify exits 0 for FIXED, 1 for NOT FIXED, 2 for an error. make prints that
# code, but itself exits 2 for both 1 and 2.
verify: running
	$(COMPOSE) run --rm --no-deps --entrypoint verify iam

# Tests the pipeline: sets each lab up on a new emulator, checks that its
# problem is found, and removes it. The default is IAM_CHECK_LABS in
# lab/lab.env; make check-labs LABS=5,13 or LABS=all picks others.
check-labs: clean building
	$(COMPOSE) run --rm --entrypoint check iam $(if $(LABS),-labs '$(LABS)')

# Removes the lab: the emulator and everything in it. The first down also
# closes any open make shell, which would keep the volume in use.
clean:
	$(COMPOSE) down --remove-orphans
	$(COMPOSE) down -v

# Builds both images; what didn't change comes from Docker's cache.
building:
	@docker image inspect iam iam-emulator >/dev/null 2>&1 || echo "Building the lab, a few minutes the first time..." >&2
	@scripts/build-emulator.sh iam-emulator
	$(COMPOSE) build --quiet iam

running:
	@docker compose -f lab/compose.yaml ps -q --status running emulator | grep -q . || { echo "Run make demo first." >&2; exit 2; }

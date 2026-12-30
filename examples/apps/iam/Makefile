.PHONY: test demo shell verify check-labs clean building running
COMPOSE = DOCKER_CLI_HINTS=false docker compose --progress quiet -f lab/compose.yaml
DEMO_RUN = iam $(if $(LAB),-lab '$(LAB)')

test: ## the unit tests; they need no Docker
	go vet ./...
	go test ./...

# Sets one lab up on a new emulator, finds its problems, prints the fix and
# leaves the lab running: lab 4, or make demo LAB=13.
# If it ends in any other way, also with Ctrl-C, the emulator goes too.
# set -m gives a command its own process group, and the terminal sends Ctrl-C
# only to the group in front. So make doesn't get it: the second one would end
# make before the lab is removed. Without the exit, a newer bash runs sh in its
# own place, in make's group.
demo:
	@set -m 2>/dev/null; sh -c "$$DEMO"; exit $$?

# What make demo runs. -T: Ctrl-C comes to this script too, not only to the
# program in the container.
define DEMO
stopped= started=
trap 'stopped=1' INT
trap '' TSTP
$(MAKE) --no-print-directory clean && $(MAKE) --no-print-directory building \
  && [ -z "$$stopped" ] && started=1 && $(COMPOSE) run -T --rm $(DEMO_RUN)
code=$$?
[ $$code = 0 ] && [ -z "$$stopped" ] && exit 0
[ -z "$$started$$stopped" ] && exit $$code # there is no lab yet
[ $$code -lt 2 ] && [ -n "$$stopped" ] && code=130

# In its own group, behind this one, the cleanup gets no Ctrl-C. Ignoring it
# is not enough: docker compose turns the signal on again. After a minute it
# is stopped, as Ctrl-C can't do that.
trap '' INT
echo "Removing the lab, a few seconds..." >&2
set -m 2>/dev/null
$(MAKE) --no-print-directory clean </dev/null & clean=$$!
{ sleep 60; kill -9 -$$clean || kill -9 $$clean; } </dev/null >/dev/null 2>&1 & timer=$$!
set +m # or bash reports each job
wait $$clean 2>/dev/null || echo "Could not remove the lab. Check that Docker is running, then run: make clean" >&2
{ kill -9 -$$timer || kill -9 $$timer; } 2>/dev/null
exit $$code
endef
export DEMO

# A shell with the AWS CLI pointed at the emulator.
shell: running
	@$(COMPOSE) run --rm --no-deps --entrypoint lab/aws-shell.sh iam

# verify exits 0 for FIXED, 1 for NOT FIXED, 2 for an error. make prints that
# code, but itself exits 2 for both 1 and 2.
verify: running
	@$(COMPOSE) run --rm --no-deps --entrypoint verify iam

# Tests the pipeline: sets each lab up on a new emulator, checks that its
# problem is found, and removes it. The default is IAM_CHECK_LABS in
# lab/lab.env; make check-labs LABS=5,13 or LABS=all picks others.
check-labs: clean building
	@$(COMPOSE) run --rm --entrypoint check iam $(if $(LABS),-labs '$(LABS)')

# Removes the lab: the emulator and everything in it. The first down also
# closes any open make shell, which would keep the volume in use.
clean:
	@$(COMPOSE) down --remove-orphans
	@$(COMPOSE) down -v

# Builds both images; what didn't change comes from Docker's cache.
building:
	@docker image inspect iam iam-emulator >/dev/null 2>&1 || echo "Building the lab, a few minutes the first time..." >&2
	@scripts/build-emulator.sh iam-emulator
	@$(COMPOSE) build --quiet iam

running:
	@docker compose -f lab/compose.yaml ps -q --status running emulator | grep -q . || { echo "Run make demo first." >&2; exit 2; }

.PHONY: test demo shell
test: ## the unit tests; they need no Docker
	go vet ./...
	go test ./...

# The whole demo, in Docker. The name is how make shell finds it.
demo:
	docker compose -f lab/compose.yaml run --rm --build --name ec2-lab ec2

# While make demo waits: a shell in its container, with the AWS CLI pointed
# at the emulator.
shell:
	docker exec -it ec2-lab lab/aws-shell.sh

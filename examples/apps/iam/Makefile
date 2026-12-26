.PHONY: install test demo run
install: ## Steampipe's AWS extension, where IAM_EXTENSION in pipeline.env says
	./scripts/install-steampipe.sh

test: ## the unit tests; they need no Docker
	go vet ./...
	go test ./...

# The labs without Docker, with the settings of both .env files:
# make run, or make run LABS=all (any value -labs takes).
run:
	set -a && . ./pipeline.env && . ./lab/lab.env && set +a && go run . $(if $(LABS),-labs $(LABS))

# The labs, in Docker: make demo, or make demo LABS=all.
demo:
	docker compose -f lab/compose.yaml run --rm --build iam $(if $(LABS),-labs $(LABS))

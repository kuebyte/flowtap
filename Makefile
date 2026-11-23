.PHONY: app run dmg test geoip clean

APP_BUNDLE := build/FlowTap.app

app:
	@chmod +x scripts/bundle-app.sh
	@./scripts/bundle-app.sh

run: app
	@open "$(APP_BUNDLE)"

dmg:
	@chmod +x scripts/bundle-app.sh scripts/build-dmg.sh
	@./scripts/build-dmg.sh

test:
	@cd core && go vet ./... && go test -race ./...

geoip:
	@mkdir -p data
	@cd core && go run ./cmd/flowtapd geoip-update --output ../data/dbip-country-lite.mmdb

clean:
	@pkill -x FlowTap 2>/dev/null || true
	@rm -rf build app/.build

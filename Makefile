.PHONY: app run clean

APP_BUNDLE := build/FlowTap.app

app:
	@chmod +x scripts/bundle-app.sh
	@./scripts/bundle-app.sh

run: app
	@open "$(APP_BUNDLE)"

clean:
	@pkill -x FlowTap 2>/dev/null || true
	@rm -rf build app/.build

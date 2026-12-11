# shellcheck shell=bash
# Sourced by chainkit's shared release and install scripts.
# shellcheck disable=SC2034
package_name=assetcheck
# shellcheck disable=SC2034
package_strip_v=1
# shellcheck disable=SC2034
package_version_var=github.com/astr4liteEx/assetcheck/internal/app.Version
# shellcheck disable=SC2034
package_builds=("bin/assetcheck=./cmd/assetcheck")
# shellcheck disable=SC2034
package_files=("README.md=README.md" "LICENSE=LICENSE" "schema=schema")

package_stage() {
	local stage=$1
	find "$stage" -type d -exec chmod 755 {} +
}

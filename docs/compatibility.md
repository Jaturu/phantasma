# UniFi OS Server compatibility

phantasma relies on UniFi OS Server's internal APIs, which can change in any release (see [UniFi behavior to know](unifi-behavior.md)). This page lists the UniFi OS Server versions each phantasma release has passed the full [end-to-end suite](testing.md) against.

A version appears here only after a passing run. A version that is missing has not been tested, which does not mean it fails.

<!-- compat-table: rows are maintained by scripts/record-compat.sh -->
| phantasma | UniFi OS Server versions that passed |
| --- | --- |
| 0.1.0 | 5.1.42, 6.0.24 |

## How the table is kept current

- Every release tag runs the suite against the newest UniFi OS Server image, and a pass adds that version to the release's row.
- A daily check looks for a new UniFi OS Server image version and runs the suite of the newest phantasma release against it. A pass opens a pull request adding the version to the table. A failure opens an issue with a link to the run.

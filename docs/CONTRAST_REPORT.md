# Color contrast verification

Generated from the canonical JSON block in [PALETTE.md](PALETTE.md).
Reproduce: `python3 docs/check_design_contrast.py --check`.

Result: **294 required palette pairs passed**.

Checks opaque palette combinations, not actual browser rendering, legacy badge treatments, color-vision robustness or full WCAG compliance.

| Theme | Role | Foreground | Background | Ratio | Required |
|---|---|---|---|---:|---:|
| dark | text.primary on background | `#ECECEF` | `#111314` | 15.803:1 | 4.5:1 |
| dark | text.secondary on background | `#9FA0A8` | `#111314` | 7.158:1 | 4.5:1 |
| dark | text.link on background | `#75B5E5` | `#111314` | 8.426:1 | 4.5:1 |
| dark | text.link-hover on background | `#9ACCF1` | `#111314` | 10.897:1 | 4.5:1 |
| dark | severity.critical on background | `#FF6D7D` | `#111314` | 6.863:1 | 4.5:1 |
| dark | severity.high on background | `#F98035` | `#111314` | 7.246:1 | 4.5:1 |
| dark | severity.medium on background | `#D4AC3A` | `#111314` | 8.661:1 | 4.5:1 |
| dark | severity.low on background | `#56ADE8` | `#111314` | 7.576:1 | 4.5:1 |
| dark | severity.informational on background | `#9EA3AB` | `#111314` | 7.347:1 | 4.5:1 |
| dark | severity.none on background | `#9FA0A8` | `#111314` | 7.158:1 | 4.5:1 |
| dark | severity.unscored on background | `#9FA0A8` | `#111314` | 7.158:1 | 4.5:1 |
| dark | status.success on background | `#65C987` | `#111314` | 9.101:1 | 4.5:1 |
| dark | status.resolved on background | `#65C987` | `#111314` | 9.101:1 | 4.5:1 |
| dark | status.available on background | `#65C987` | `#111314` | 9.101:1 | 4.5:1 |
| dark | status.warning on background | `#E6CB48` | `#111314` | 11.535:1 | 4.5:1 |
| dark | status.degraded on background | `#E6CB48` | `#111314` | 11.535:1 | 4.5:1 |
| dark | status.error on background | `#F88C83` | `#111314` | 8.048:1 | 4.5:1 |
| dark | status.unavailable on background | `#F88C83` | `#111314` | 8.048:1 | 4.5:1 |
| dark | status.unknown on background | `#A5A9A9` | `#111314` | 7.850:1 | 4.5:1 |
| dark | selection-marker on background | `#5299D2` | `#111314` | 6.074:1 | 3.0:1 |
| dark | focus on background | `#ECECEF` | `#111314` | 15.803:1 | 3.0:1 |
| dark | functional border on background | `#828282` | `#111314` | 4.848:1 | 3.0:1 |
| dark | accent-primary on background | `#4089C2` | `#111314` | 4.947:1 | 3.0:1 |
| dark | accent-hover on background | `#5299D2` | `#111314` | 6.074:1 | 3.0:1 |
| dark | accent-pressed on background | `#3F87C1` | `#111314` | 4.833:1 | 3.0:1 |
| dark | text.primary on layer-sidebar | `#ECECEF` | `#1A1A1B` | 14.750:1 | 4.5:1 |
| dark | text.secondary on layer-sidebar | `#9FA0A8` | `#1A1A1B` | 6.681:1 | 4.5:1 |
| dark | text.link on layer-sidebar | `#75B5E5` | `#1A1A1B` | 7.865:1 | 4.5:1 |
| dark | text.link-hover on layer-sidebar | `#9ACCF1` | `#1A1A1B` | 10.171:1 | 4.5:1 |
| dark | severity.critical on layer-sidebar | `#FF6D7D` | `#1A1A1B` | 6.406:1 | 4.5:1 |
| dark | severity.high on layer-sidebar | `#F98035` | `#1A1A1B` | 6.764:1 | 4.5:1 |
| dark | severity.medium on layer-sidebar | `#D4AC3A` | `#1A1A1B` | 8.084:1 | 4.5:1 |
| dark | severity.low on layer-sidebar | `#56ADE8` | `#1A1A1B` | 7.071:1 | 4.5:1 |
| dark | severity.informational on layer-sidebar | `#9EA3AB` | `#1A1A1B` | 6.858:1 | 4.5:1 |
| dark | severity.none on layer-sidebar | `#9FA0A8` | `#1A1A1B` | 6.681:1 | 4.5:1 |
| dark | severity.unscored on layer-sidebar | `#9FA0A8` | `#1A1A1B` | 6.681:1 | 4.5:1 |
| dark | status.success on layer-sidebar | `#65C987` | `#1A1A1B` | 8.495:1 | 4.5:1 |
| dark | status.resolved on layer-sidebar | `#65C987` | `#1A1A1B` | 8.495:1 | 4.5:1 |
| dark | status.available on layer-sidebar | `#65C987` | `#1A1A1B` | 8.495:1 | 4.5:1 |
| dark | status.warning on layer-sidebar | `#E6CB48` | `#1A1A1B` | 10.766:1 | 4.5:1 |
| dark | status.degraded on layer-sidebar | `#E6CB48` | `#1A1A1B` | 10.766:1 | 4.5:1 |
| dark | status.error on layer-sidebar | `#F88C83` | `#1A1A1B` | 7.512:1 | 4.5:1 |
| dark | status.unavailable on layer-sidebar | `#F88C83` | `#1A1A1B` | 7.512:1 | 4.5:1 |
| dark | status.unknown on layer-sidebar | `#A5A9A9` | `#1A1A1B` | 7.327:1 | 4.5:1 |
| dark | selection-marker on layer-sidebar | `#5299D2` | `#1A1A1B` | 5.669:1 | 3.0:1 |
| dark | focus on layer-sidebar | `#ECECEF` | `#1A1A1B` | 14.750:1 | 3.0:1 |
| dark | functional border on layer-sidebar | `#828282` | `#1A1A1B` | 4.525:1 | 3.0:1 |
| dark | accent-primary on layer-sidebar | `#4089C2` | `#1A1A1B` | 4.617:1 | 3.0:1 |
| dark | accent-hover on layer-sidebar | `#5299D2` | `#1A1A1B` | 5.669:1 | 3.0:1 |
| dark | accent-pressed on layer-sidebar | `#3F87C1` | `#1A1A1B` | 4.511:1 | 3.0:1 |
| dark | text.primary on layer-01 | `#ECECEF` | `#1C1C1E` | 14.431:1 | 4.5:1 |
| dark | text.secondary on layer-01 | `#9FA0A8` | `#1C1C1E` | 6.537:1 | 4.5:1 |
| dark | text.link on layer-01 | `#75B5E5` | `#1C1C1E` | 7.695:1 | 4.5:1 |
| dark | text.link-hover on layer-01 | `#9ACCF1` | `#1C1C1E` | 9.951:1 | 4.5:1 |
| dark | severity.critical on layer-01 | `#FF6D7D` | `#1C1C1E` | 6.268:1 | 4.5:1 |
| dark | severity.high on layer-01 | `#F98035` | `#1C1C1E` | 6.617:1 | 4.5:1 |
| dark | severity.medium on layer-01 | `#D4AC3A` | `#1C1C1E` | 7.909:1 | 4.5:1 |
| dark | severity.low on layer-01 | `#56ADE8` | `#1C1C1E` | 6.918:1 | 4.5:1 |
| dark | severity.informational on layer-01 | `#9EA3AB` | `#1C1C1E` | 6.709:1 | 4.5:1 |
| dark | severity.none on layer-01 | `#9FA0A8` | `#1C1C1E` | 6.537:1 | 4.5:1 |
| dark | severity.unscored on layer-01 | `#9FA0A8` | `#1C1C1E` | 6.537:1 | 4.5:1 |
| dark | status.success on layer-01 | `#65C987` | `#1C1C1E` | 8.311:1 | 4.5:1 |
| dark | status.resolved on layer-01 | `#65C987` | `#1C1C1E` | 8.311:1 | 4.5:1 |
| dark | status.available on layer-01 | `#65C987` | `#1C1C1E` | 8.311:1 | 4.5:1 |
| dark | status.warning on layer-01 | `#E6CB48` | `#1C1C1E` | 10.533:1 | 4.5:1 |
| dark | status.degraded on layer-01 | `#E6CB48` | `#1C1C1E` | 10.533:1 | 4.5:1 |
| dark | status.error on layer-01 | `#F88C83` | `#1C1C1E` | 7.349:1 | 4.5:1 |
| dark | status.unavailable on layer-01 | `#F88C83` | `#1C1C1E` | 7.349:1 | 4.5:1 |
| dark | status.unknown on layer-01 | `#A5A9A9` | `#1C1C1E` | 7.169:1 | 4.5:1 |
| dark | selection-marker on layer-01 | `#5299D2` | `#1C1C1E` | 5.547:1 | 3.0:1 |
| dark | focus on layer-01 | `#ECECEF` | `#1C1C1E` | 14.431:1 | 3.0:1 |
| dark | functional border on layer-01 | `#828282` | `#1C1C1E` | 4.428:1 | 3.0:1 |
| dark | accent-primary on layer-01 | `#4089C2` | `#1C1C1E` | 4.517:1 | 3.0:1 |
| dark | accent-hover on layer-01 | `#5299D2` | `#1C1C1E` | 5.547:1 | 3.0:1 |
| dark | accent-pressed on layer-01 | `#3F87C1` | `#1C1C1E` | 4.413:1 | 3.0:1 |
| dark | text.primary on layer-02 | `#ECECEF` | `#252528` | 12.964:1 | 4.5:1 |
| dark | text.secondary on layer-02 | `#9FA0A8` | `#252528` | 5.872:1 | 4.5:1 |
| dark | text.link on layer-02 | `#75B5E5` | `#252528` | 6.913:1 | 4.5:1 |
| dark | text.link-hover on layer-02 | `#9ACCF1` | `#252528` | 8.939:1 | 4.5:1 |
| dark | severity.critical on layer-02 | `#FF6D7D` | `#252528` | 5.630:1 | 4.5:1 |
| dark | severity.high on layer-02 | `#F98035` | `#252528` | 5.944:1 | 4.5:1 |
| dark | severity.medium on layer-02 | `#D4AC3A` | `#252528` | 7.105:1 | 4.5:1 |
| dark | severity.low on layer-02 | `#56ADE8` | `#252528` | 6.215:1 | 4.5:1 |
| dark | severity.informational on layer-02 | `#9EA3AB` | `#252528` | 6.027:1 | 4.5:1 |
| dark | severity.none on layer-02 | `#9FA0A8` | `#252528` | 5.872:1 | 4.5:1 |
| dark | severity.unscored on layer-02 | `#9FA0A8` | `#252528` | 5.872:1 | 4.5:1 |
| dark | status.success on layer-02 | `#65C987` | `#252528` | 7.466:1 | 4.5:1 |
| dark | status.resolved on layer-02 | `#65C987` | `#252528` | 7.466:1 | 4.5:1 |
| dark | status.available on layer-02 | `#65C987` | `#252528` | 7.466:1 | 4.5:1 |
| dark | status.warning on layer-02 | `#E6CB48` | `#252528` | 9.462:1 | 4.5:1 |
| dark | status.degraded on layer-02 | `#E6CB48` | `#252528` | 9.462:1 | 4.5:1 |
| dark | status.error on layer-02 | `#F88C83` | `#252528` | 6.602:1 | 4.5:1 |
| dark | status.unavailable on layer-02 | `#F88C83` | `#252528` | 6.602:1 | 4.5:1 |
| dark | status.unknown on layer-02 | `#A5A9A9` | `#252528` | 6.440:1 | 4.5:1 |
| dark | selection-marker on layer-02 | `#5299D2` | `#252528` | 4.983:1 | 3.0:1 |
| dark | focus on layer-02 | `#ECECEF` | `#252528` | 12.964:1 | 3.0:1 |
| dark | functional border on layer-02 | `#828282` | `#252528` | 3.977:1 | 3.0:1 |
| dark | accent-primary on layer-02 | `#4089C2` | `#252528` | 4.058:1 | 3.0:1 |
| dark | accent-hover on layer-02 | `#5299D2` | `#252528` | 4.983:1 | 3.0:1 |
| dark | accent-pressed on layer-02 | `#3F87C1` | `#252528` | 3.965:1 | 3.0:1 |
| dark | text.primary on layer-hover | `#ECECEF` | `#2C2C30` | 11.795:1 | 4.5:1 |
| dark | text.secondary on layer-hover | `#9FA0A8` | `#2C2C30` | 5.343:1 | 4.5:1 |
| dark | text.link on layer-hover | `#75B5E5` | `#2C2C30` | 6.289:1 | 4.5:1 |
| dark | text.link-hover on layer-hover | `#9ACCF1` | `#2C2C30` | 8.133:1 | 4.5:1 |
| dark | severity.critical on layer-hover | `#FF6D7D` | `#2C2C30` | 5.123:1 | 4.5:1 |
| dark | severity.high on layer-hover | `#F98035` | `#2C2C30` | 5.408:1 | 4.5:1 |
| dark | severity.medium on layer-hover | `#D4AC3A` | `#2C2C30` | 6.464:1 | 4.5:1 |
| dark | severity.low on layer-hover | `#56ADE8` | `#2C2C30` | 5.654:1 | 4.5:1 |
| dark | severity.informational on layer-hover | `#9EA3AB` | `#2C2C30` | 5.484:1 | 4.5:1 |
| dark | severity.none on layer-hover | `#9FA0A8` | `#2C2C30` | 5.343:1 | 4.5:1 |
| dark | severity.unscored on layer-hover | `#9FA0A8` | `#2C2C30` | 5.343:1 | 4.5:1 |
| dark | status.success on layer-hover | `#65C987` | `#2C2C30` | 6.793:1 | 4.5:1 |
| dark | status.resolved on layer-hover | `#65C987` | `#2C2C30` | 6.793:1 | 4.5:1 |
| dark | status.available on layer-hover | `#65C987` | `#2C2C30` | 6.793:1 | 4.5:1 |
| dark | status.warning on layer-hover | `#E6CB48` | `#2C2C30` | 8.609:1 | 4.5:1 |
| dark | status.degraded on layer-hover | `#E6CB48` | `#2C2C30` | 8.609:1 | 4.5:1 |
| dark | status.error on layer-hover | `#F88C83` | `#2C2C30` | 6.007:1 | 4.5:1 |
| dark | status.unavailable on layer-hover | `#F88C83` | `#2C2C30` | 6.007:1 | 4.5:1 |
| dark | status.unknown on layer-hover | `#A5A9A9` | `#2C2C30` | 5.859:1 | 4.5:1 |
| dark | selection-marker on layer-hover | `#5299D2` | `#2C2C30` | 4.534:1 | 3.0:1 |
| dark | focus on layer-hover | `#ECECEF` | `#2C2C30` | 11.795:1 | 3.0:1 |
| dark | functional border on layer-hover | `#828282` | `#2C2C30` | 3.619:1 | 3.0:1 |
| dark | accent-primary on layer-hover | `#4089C2` | `#2C2C30` | 3.692:1 | 3.0:1 |
| dark | accent-hover on layer-hover | `#5299D2` | `#2C2C30` | 4.534:1 | 3.0:1 |
| dark | accent-pressed on layer-hover | `#3F87C1` | `#2C2C30` | 3.607:1 | 3.0:1 |
| dark | text.primary on layer-selected | `#ECECEF` | `#303030` | 11.194:1 | 4.5:1 |
| dark | text.secondary on layer-selected | `#9FA0A8` | `#303030` | 5.071:1 | 4.5:1 |
| dark | text.link on layer-selected | `#75B5E5` | `#303030` | 5.969:1 | 4.5:1 |
| dark | text.link-hover on layer-selected | `#9ACCF1` | `#303030` | 7.719:1 | 4.5:1 |
| dark | severity.critical on layer-selected | `#FF6D7D` | `#303030` | 4.862:1 | 4.5:1 |
| dark | severity.high on layer-selected | `#F98035` | `#303030` | 5.133:1 | 4.5:1 |
| dark | severity.medium on layer-selected | `#D4AC3A` | `#303030` | 6.135:1 | 4.5:1 |
| dark | severity.low on layer-selected | `#56ADE8` | `#303030` | 5.366:1 | 4.5:1 |
| dark | severity.informational on layer-selected | `#9EA3AB` | `#303030` | 5.204:1 | 4.5:1 |
| dark | severity.none on layer-selected | `#9FA0A8` | `#303030` | 5.071:1 | 4.5:1 |
| dark | severity.unscored on layer-selected | `#9FA0A8` | `#303030` | 5.071:1 | 4.5:1 |
| dark | status.success on layer-selected | `#65C987` | `#303030` | 6.447:1 | 4.5:1 |
| dark | status.resolved on layer-selected | `#65C987` | `#303030` | 6.447:1 | 4.5:1 |
| dark | status.available on layer-selected | `#65C987` | `#303030` | 6.447:1 | 4.5:1 |
| dark | status.warning on layer-selected | `#E6CB48` | `#303030` | 8.171:1 | 4.5:1 |
| dark | status.degraded on layer-selected | `#E6CB48` | `#303030` | 8.171:1 | 4.5:1 |
| dark | status.error on layer-selected | `#F88C83` | `#303030` | 5.700:1 | 4.5:1 |
| dark | status.unavailable on layer-selected | `#F88C83` | `#303030` | 5.700:1 | 4.5:1 |
| dark | status.unknown on layer-selected | `#A5A9A9` | `#303030` | 5.561:1 | 4.5:1 |
| dark | selection-marker on layer-selected | `#5299D2` | `#303030` | 4.303:1 | 3.0:1 |
| dark | focus on layer-selected | `#ECECEF` | `#303030` | 11.194:1 | 3.0:1 |
| dark | functional border on layer-selected | `#828282` | `#303030` | 3.434:1 | 3.0:1 |
| dark | accent-primary on layer-selected | `#4089C2` | `#303030` | 3.504:1 | 3.0:1 |
| dark | accent-hover on layer-selected | `#5299D2` | `#303030` | 4.303:1 | 3.0:1 |
| dark | accent-pressed on layer-selected | `#3F87C1` | `#303030` | 3.423:1 | 3.0:1 |
| dark | text.primary on layer-selected-hover | `#ECECEF` | `#353535` | 10.404:1 | 4.5:1 |
| dark | text.secondary on layer-selected-hover | `#9FA0A8` | `#353535` | 4.713:1 | 4.5:1 |
| dark | text.link on layer-selected-hover | `#75B5E5` | `#353535` | 5.547:1 | 4.5:1 |
| dark | text.link-hover on layer-selected-hover | `#9ACCF1` | `#353535` | 7.174:1 | 4.5:1 |
| dark | severity.critical on layer-selected-hover | `#FF6D7D` | `#353535` | 4.518:1 | 4.5:1 |
| dark | severity.high on layer-selected-hover | `#F98035` | `#353535` | 4.770:1 | 4.5:1 |
| dark | severity.medium on layer-selected-hover | `#D4AC3A` | `#353535` | 5.702:1 | 4.5:1 |
| dark | severity.low on layer-selected-hover | `#56ADE8` | `#353535` | 4.987:1 | 4.5:1 |
| dark | severity.informational on layer-selected-hover | `#9EA3AB` | `#353535` | 4.837:1 | 4.5:1 |
| dark | severity.none on layer-selected-hover | `#9FA0A8` | `#353535` | 4.713:1 | 4.5:1 |
| dark | severity.unscored on layer-selected-hover | `#9FA0A8` | `#353535` | 4.713:1 | 4.5:1 |
| dark | status.success on layer-selected-hover | `#65C987` | `#353535` | 5.992:1 | 4.5:1 |
| dark | status.resolved on layer-selected-hover | `#65C987` | `#353535` | 5.992:1 | 4.5:1 |
| dark | status.available on layer-selected-hover | `#65C987` | `#353535` | 5.992:1 | 4.5:1 |
| dark | status.warning on layer-selected-hover | `#E6CB48` | `#353535` | 7.594:1 | 4.5:1 |
| dark | status.degraded on layer-selected-hover | `#E6CB48` | `#353535` | 7.594:1 | 4.5:1 |
| dark | status.error on layer-selected-hover | `#F88C83` | `#353535` | 5.298:1 | 4.5:1 |
| dark | status.unavailable on layer-selected-hover | `#F88C83` | `#353535` | 5.298:1 | 4.5:1 |
| dark | status.unknown on layer-selected-hover | `#A5A9A9` | `#353535` | 5.168:1 | 4.5:1 |
| dark | selection-marker on layer-selected-hover | `#5299D2` | `#353535` | 3.999:1 | 3.0:1 |
| dark | focus on layer-selected-hover | `#ECECEF` | `#353535` | 10.404:1 | 3.0:1 |
| dark | functional border on layer-selected-hover | `#828282` | `#353535` | 3.192:1 | 3.0:1 |
| dark | accent-primary on layer-selected-hover | `#4089C2` | `#353535` | 3.257:1 | 3.0:1 |
| dark | accent-hover on layer-selected-hover | `#5299D2` | `#353535` | 3.999:1 | 3.0:1 |
| dark | accent-pressed on layer-selected-hover | `#3F87C1` | `#353535` | 3.182:1 | 3.0:1 |
| dark | button text on accent-primary | `#111314` | `#4089C2` | 4.947:1 | 4.5:1 |
| dark | focus gap on accent-primary | `#111314` | `#4089C2` | 4.947:1 | 3.0:1 |
| dark | button text on accent-hover | `#111314` | `#5299D2` | 6.074:1 | 4.5:1 |
| dark | focus gap on accent-hover | `#111314` | `#5299D2` | 6.074:1 | 3.0:1 |
| dark | button text on accent-pressed | `#111314` | `#3F87C1` | 4.833:1 | 4.5:1 |
| dark | focus gap on accent-pressed | `#111314` | `#3F87C1` | 4.833:1 | 3.0:1 |
| dark | focus ring against gap | `#ECECEF` | `#111314` | 15.803:1 | 3.0:1 |
| light | text.primary on background | `#000000` | `#F0F0F0` | 18.427:1 | 4.5:1 |
| light | text.secondary on background | `#505050` | `#F0F0F0` | 7.075:1 | 4.5:1 |
| light | text.link on background | `#1C5D91` | `#F0F0F0` | 6.094:1 | 4.5:1 |
| light | text.link-hover on background | `#19486F` | `#F0F0F0` | 8.384:1 | 4.5:1 |
| light | severity.critical on background | `#991B1B` | `#F0F0F0` | 7.292:1 | 4.5:1 |
| light | severity.high on background | `#A64B00` | `#F0F0F0` | 5.079:1 | 4.5:1 |
| light | severity.medium on background | `#795E00` | `#F0F0F0` | 5.397:1 | 4.5:1 |
| light | severity.low on background | `#525B61` | `#F0F0F0` | 6.086:1 | 4.5:1 |
| light | severity.informational on background | `#405D7A` | `#F0F0F0` | 6.013:1 | 4.5:1 |
| light | severity.none on background | `#596269` | `#F0F0F0` | 5.459:1 | 4.5:1 |
| light | severity.unscored on background | `#505050` | `#F0F0F0` | 7.075:1 | 4.5:1 |
| light | status.success on background | `#226B3A` | `#F0F0F0` | 5.701:1 | 4.5:1 |
| light | status.resolved on background | `#226B3A` | `#F0F0F0` | 5.701:1 | 4.5:1 |
| light | status.available on background | `#226B3A` | `#F0F0F0` | 5.701:1 | 4.5:1 |
| light | status.warning on background | `#795E00` | `#F0F0F0` | 5.397:1 | 4.5:1 |
| light | status.degraded on background | `#795E00` | `#F0F0F0` | 5.397:1 | 4.5:1 |
| light | status.error on background | `#B42318` | `#F0F0F0` | 5.769:1 | 4.5:1 |
| light | status.unavailable on background | `#B42318` | `#F0F0F0` | 5.769:1 | 4.5:1 |
| light | status.unknown on background | `#525B61` | `#F0F0F0` | 6.086:1 | 4.5:1 |
| light | selection-marker on background | `#23669E` | `#F0F0F0` | 5.317:1 | 3.0:1 |
| light | focus on background | `#000000` | `#F0F0F0` | 18.427:1 | 3.0:1 |
| light | functional border on background | `#757575` | `#F0F0F0` | 4.043:1 | 3.0:1 |
| light | accent-primary on background | `#23669E` | `#F0F0F0` | 5.317:1 | 3.0:1 |
| light | accent-hover on background | `#1D5786` | `#F0F0F0` | 6.677:1 | 3.0:1 |
| light | accent-pressed on background | `#19486F` | `#F0F0F0` | 8.384:1 | 3.0:1 |
| light | text.primary on surface | `#000000` | `#FFFFFF` | 21.000:1 | 4.5:1 |
| light | text.secondary on surface | `#505050` | `#FFFFFF` | 8.063:1 | 4.5:1 |
| light | text.link on surface | `#1C5D91` | `#FFFFFF` | 6.944:1 | 4.5:1 |
| light | text.link-hover on surface | `#19486F` | `#FFFFFF` | 9.555:1 | 4.5:1 |
| light | severity.critical on surface | `#991B1B` | `#FFFFFF` | 8.310:1 | 4.5:1 |
| light | severity.high on surface | `#A64B00` | `#FFFFFF` | 5.789:1 | 4.5:1 |
| light | severity.medium on surface | `#795E00` | `#FFFFFF` | 6.151:1 | 4.5:1 |
| light | severity.low on surface | `#525B61` | `#FFFFFF` | 6.936:1 | 4.5:1 |
| light | severity.informational on surface | `#405D7A` | `#FFFFFF` | 6.852:1 | 4.5:1 |
| light | severity.none on surface | `#596269` | `#FFFFFF` | 6.221:1 | 4.5:1 |
| light | severity.unscored on surface | `#505050` | `#FFFFFF` | 8.063:1 | 4.5:1 |
| light | status.success on surface | `#226B3A` | `#FFFFFF` | 6.497:1 | 4.5:1 |
| light | status.resolved on surface | `#226B3A` | `#FFFFFF` | 6.497:1 | 4.5:1 |
| light | status.available on surface | `#226B3A` | `#FFFFFF` | 6.497:1 | 4.5:1 |
| light | status.warning on surface | `#795E00` | `#FFFFFF` | 6.151:1 | 4.5:1 |
| light | status.degraded on surface | `#795E00` | `#FFFFFF` | 6.151:1 | 4.5:1 |
| light | status.error on surface | `#B42318` | `#FFFFFF` | 6.574:1 | 4.5:1 |
| light | status.unavailable on surface | `#B42318` | `#FFFFFF` | 6.574:1 | 4.5:1 |
| light | status.unknown on surface | `#525B61` | `#FFFFFF` | 6.936:1 | 4.5:1 |
| light | selection-marker on surface | `#23669E` | `#FFFFFF` | 6.059:1 | 3.0:1 |
| light | focus on surface | `#000000` | `#FFFFFF` | 21.000:1 | 3.0:1 |
| light | functional border on surface | `#757575` | `#FFFFFF` | 4.608:1 | 3.0:1 |
| light | accent-primary on surface | `#23669E` | `#FFFFFF` | 6.059:1 | 3.0:1 |
| light | accent-hover on surface | `#1D5786` | `#FFFFFF` | 7.609:1 | 3.0:1 |
| light | accent-pressed on surface | `#19486F` | `#FFFFFF` | 9.555:1 | 3.0:1 |
| light | text.primary on surface-subtle | `#000000` | `#F5F5F5` | 19.262:1 | 4.5:1 |
| light | text.secondary on surface-subtle | `#505050` | `#F5F5F5` | 7.396:1 | 4.5:1 |
| light | text.link on surface-subtle | `#1C5D91` | `#F5F5F5` | 6.370:1 | 4.5:1 |
| light | text.link-hover on surface-subtle | `#19486F` | `#F5F5F5` | 8.764:1 | 4.5:1 |
| light | severity.critical on surface-subtle | `#991B1B` | `#F5F5F5` | 7.622:1 | 4.5:1 |
| light | severity.high on surface-subtle | `#A64B00` | `#F5F5F5` | 5.310:1 | 4.5:1 |
| light | severity.medium on surface-subtle | `#795E00` | `#F5F5F5` | 5.642:1 | 4.5:1 |
| light | severity.low on surface-subtle | `#525B61` | `#F5F5F5` | 6.362:1 | 4.5:1 |
| light | severity.informational on surface-subtle | `#405D7A` | `#F5F5F5` | 6.285:1 | 4.5:1 |
| light | severity.none on surface-subtle | `#596269` | `#F5F5F5` | 5.706:1 | 4.5:1 |
| light | severity.unscored on surface-subtle | `#505050` | `#F5F5F5` | 7.396:1 | 4.5:1 |
| light | status.success on surface-subtle | `#226B3A` | `#F5F5F5` | 5.959:1 | 4.5:1 |
| light | status.resolved on surface-subtle | `#226B3A` | `#F5F5F5` | 5.959:1 | 4.5:1 |
| light | status.available on surface-subtle | `#226B3A` | `#F5F5F5` | 5.959:1 | 4.5:1 |
| light | status.warning on surface-subtle | `#795E00` | `#F5F5F5` | 5.642:1 | 4.5:1 |
| light | status.degraded on surface-subtle | `#795E00` | `#F5F5F5` | 5.642:1 | 4.5:1 |
| light | status.error on surface-subtle | `#B42318` | `#F5F5F5` | 6.030:1 | 4.5:1 |
| light | status.unavailable on surface-subtle | `#B42318` | `#F5F5F5` | 6.030:1 | 4.5:1 |
| light | status.unknown on surface-subtle | `#525B61` | `#F5F5F5` | 6.362:1 | 4.5:1 |
| light | selection-marker on surface-subtle | `#23669E` | `#F5F5F5` | 5.558:1 | 3.0:1 |
| light | focus on surface-subtle | `#000000` | `#F5F5F5` | 19.262:1 | 3.0:1 |
| light | functional border on surface-subtle | `#757575` | `#F5F5F5` | 4.226:1 | 3.0:1 |
| light | accent-primary on surface-subtle | `#23669E` | `#F5F5F5` | 5.558:1 | 3.0:1 |
| light | accent-hover on surface-subtle | `#1D5786` | `#F5F5F5` | 6.980:1 | 3.0:1 |
| light | accent-pressed on surface-subtle | `#19486F` | `#F5F5F5` | 8.764:1 | 3.0:1 |
| light | text.primary on conservative-selected | `#000000` | `#E5E5E5` | 16.671:1 | 4.5:1 |
| light | text.secondary on conservative-selected | `#505050` | `#E5E5E5` | 6.401:1 | 4.5:1 |
| light | text.link on conservative-selected | `#1C5D91` | `#E5E5E5` | 5.513:1 | 4.5:1 |
| light | text.link-hover on conservative-selected | `#19486F` | `#E5E5E5` | 7.585:1 | 4.5:1 |
| light | severity.critical on conservative-selected | `#991B1B` | `#E5E5E5` | 6.597:1 | 4.5:1 |
| light | severity.high on conservative-selected | `#A64B00` | `#E5E5E5` | 4.595:1 | 4.5:1 |
| light | severity.medium on conservative-selected | `#795E00` | `#E5E5E5` | 4.883:1 | 4.5:1 |
| light | severity.low on conservative-selected | `#525B61` | `#E5E5E5` | 5.506:1 | 4.5:1 |
| light | severity.informational on conservative-selected | `#405D7A` | `#E5E5E5` | 5.439:1 | 4.5:1 |
| light | severity.none on conservative-selected | `#596269` | `#E5E5E5` | 4.938:1 | 4.5:1 |
| light | severity.unscored on conservative-selected | `#505050` | `#E5E5E5` | 6.401:1 | 4.5:1 |
| light | status.success on conservative-selected | `#226B3A` | `#E5E5E5` | 5.158:1 | 4.5:1 |
| light | status.resolved on conservative-selected | `#226B3A` | `#E5E5E5` | 5.158:1 | 4.5:1 |
| light | status.available on conservative-selected | `#226B3A` | `#E5E5E5` | 5.158:1 | 4.5:1 |
| light | status.warning on conservative-selected | `#795E00` | `#E5E5E5` | 4.883:1 | 4.5:1 |
| light | status.degraded on conservative-selected | `#795E00` | `#E5E5E5` | 4.883:1 | 4.5:1 |
| light | status.error on conservative-selected | `#B42318` | `#E5E5E5` | 5.219:1 | 4.5:1 |
| light | status.unavailable on conservative-selected | `#B42318` | `#E5E5E5` | 5.219:1 | 4.5:1 |
| light | status.unknown on conservative-selected | `#525B61` | `#E5E5E5` | 5.506:1 | 4.5:1 |
| light | selection-marker on conservative-selected | `#23669E` | `#E5E5E5` | 4.810:1 | 3.0:1 |
| light | focus on conservative-selected | `#000000` | `#E5E5E5` | 16.671:1 | 3.0:1 |
| light | functional border on conservative-selected | `#757575` | `#E5E5E5` | 3.658:1 | 3.0:1 |
| light | accent-primary on conservative-selected | `#23669E` | `#E5E5E5` | 4.810:1 | 3.0:1 |
| light | accent-hover on conservative-selected | `#1D5786` | `#E5E5E5` | 6.041:1 | 3.0:1 |
| light | accent-pressed on conservative-selected | `#19486F` | `#E5E5E5` | 7.585:1 | 3.0:1 |
| light | button text on accent-primary | `#FFFFFF` | `#23669E` | 6.059:1 | 4.5:1 |
| light | focus gap on accent-primary | `#FFFFFF` | `#23669E` | 6.059:1 | 3.0:1 |
| light | button text on accent-hover | `#FFFFFF` | `#1D5786` | 7.609:1 | 4.5:1 |
| light | focus gap on accent-hover | `#FFFFFF` | `#1D5786` | 7.609:1 | 3.0:1 |
| light | button text on accent-pressed | `#FFFFFF` | `#19486F` | 9.555:1 | 4.5:1 |
| light | focus gap on accent-pressed | `#FFFFFF` | `#19486F` | 9.555:1 | 3.0:1 |
| light | focus ring against gap | `#000000` | `#FFFFFF` | 21.000:1 | 3.0:1 |
| light | white label on severity.critical | `#FFFFFF` | `#991B1B` | 8.310:1 | 4.5:1 |
| light | white label on severity.high | `#FFFFFF` | `#A64B00` | 5.789:1 | 4.5:1 |
| light | white label on severity.medium | `#FFFFFF` | `#795E00` | 6.151:1 | 4.5:1 |
| light | white label on severity.low | `#FFFFFF` | `#525B61` | 6.936:1 | 4.5:1 |
| light | white label on severity.none | `#FFFFFF` | `#596269` | 6.221:1 | 4.5:1 |

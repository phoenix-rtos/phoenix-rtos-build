# phoenix-rtos-build tests

Host-only pytest suites; no toolchain or Phoenix-RTOS build is needed. All of them (and the `port_manager`
doctests) are run by the `tests` CI workflow. Each directory tests the corresponding part of the repository:

| Directory       | Tested code                                                           |
|-----------------|-----------------------------------------------------------------------|
| `scripts/`      | `scripts/image_builder.py`, `nvm_config.py`, `strip.py`, `syspage.py` |
| `port_manager/` | `port_manager/` (dependency resolution, `port_def_to_json.sh`)        |
| `sbom/`         | `generate_sbom.py`, `build_core/sbom_*.py`, SBOM fragment producers   |

```sh
pip install -r requirements.txt
python3 -m pytest --doctest-modules tests port_manager  # everything, as CI runs it
python3 -m pytest tests/port_manager                    # a single suite
```

Coverage of the tested code, as checked by CI (`pip install coverage`):

```sh
coverage run --rcfile=tests/.coveragerc -m pytest --doctest-modules tests port_manager
coverage report --rcfile=tests/.coveragerc
```

## sbom

The fragment producer tests run `make` and `jq` (skipped if not installed).

`test_golden.py` generates the SBOM of a small made-up project and compares it with
`sbom/golden/mini-project.cdx.json`. After an intended change of the output, regenerate it and review the diff:

```sh
UPDATE_GOLDEN=1 python3 -m pytest tests/sbom/test_golden.py
```

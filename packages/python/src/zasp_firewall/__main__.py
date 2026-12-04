"""Allow `python -m zasp_firewall doctor` and `python -m zasp_firewall run -- <cmd>`."""

from zasp_firewall.cli import main

if __name__ == "__main__":
    raise SystemExit(main())

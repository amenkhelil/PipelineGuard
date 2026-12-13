"""Package entrypoint supporting both CLI triage and API daemon."""

import sys

if len(sys.argv) > 1 and sys.argv[1] in ("api", "--serve", "serve"):
    from agents.api import main
    sys.argv.pop(1)
    main()
elif len(sys.argv) > 1 and sys.argv[1] in ("mcp", "--mcp"):
    from agents.mcp_server import main
    sys.argv.pop(1)
    main()
else:
    from agents.cli import main
    main()

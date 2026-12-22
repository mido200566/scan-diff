"""Compare two small synthetic scans."""
from pathlib import Path

import scandiff

HERE = Path(__file__).parent
scandiff.main([str(HERE / "monday.xml"), str(HERE / "friday.xml"),
               "--allow", str(HERE / "allowlist.txt")])

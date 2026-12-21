import sys

if __package__:
    from .cli import main
else:
    # The installed hook runs this absolute file with -I, outside the project's import path.
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from dynamic_immunity.cli import main

sys.exit(main())

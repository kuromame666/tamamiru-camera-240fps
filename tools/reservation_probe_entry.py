import pathlib,sys
sys.path[:0]=[str(pathlib.Path(__file__).resolve().parent),str(pathlib.Path(__file__).resolve().parent/"internal_release")]
from github_reservation import main
raise SystemExit(main())

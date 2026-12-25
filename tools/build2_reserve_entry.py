import pathlib,sys
sys.path[:0]=[str(pathlib.Path(__file__).resolve().parent),str(pathlib.Path(__file__).resolve().parent/"internal_release")]
from github_reservation import reserve_main
raise SystemExit(reserve_main() if len(sys.argv)==2 and sys.argv[1]=="reserve" else 2)

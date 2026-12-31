"""Export a legacy DTrace and bpftrace script from a module policy."""

import argparse
from secimport.cli import SecImportCLI


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("policy")
    parser.add_argument("output_prefix")
    args = parser.parse_args()
    SecImportCLI.compile_sandbox_from_profile(args.policy, args.output_prefix)

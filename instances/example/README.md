# Example instance

Configuration only; no code lives here. It runs on a pinned `focc-core` release (`core_requires` in `example-os.toml`).

Local run (from this directory, with the repo venv):

    export FOCC_CONFIG=$PWD/example-os.toml
    focc-core init                                   # creates ./data, secrets, VAPID keys
    focc-core roster                                 # who is declared / created
    focc-core user-add alice                         # role and scope come from the roster; prompts for a password
    ../../core/deploy/run.sh $PWD                    # bus 127.0.0.1:8530, Desk 127.0.0.1:8600

Data (`./data`) is gitignored and never committed. See `../../docs/PRODUCT.md` for upgrades.

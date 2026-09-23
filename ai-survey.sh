if ! [ "$OPENROUTER_API_KEY" ]; then
        export OPENROUTER_API_KEY=$(aikey or macair0)
fi
if ! [ "$NVIDIA_API_KEY" ]; then
        export NVIDIA_API_KEY=$(aikey nv NVIDIABuild-Autogen-73)
fi

grok-test --experimental-memory -r 01a0cb5c-02af-7402-a19e-c10e25bddba2 "$@"


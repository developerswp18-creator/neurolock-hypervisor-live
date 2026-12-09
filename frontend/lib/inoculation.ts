import { runInoculationDemo } from "./api";
import { simulateInoculation } from "./localSim";
import { useStore } from "./store";
import { deliver } from "./telemetry";

const API_DOWN = "API unreachable. Start the backend (uvicorn main:app, see README) and retry.";

/**
 * Cross-agent MCP inoculation demo: Agent-A is poisoned and quarantined, then Agent-B is blocked from immune memory alone.
 * `allowOffline` plays a clearly labelled browser-side illustration when the API is unreachable (used by the Auto Judge Demo).
 */
export async function startInoculation(allowOffline = false): Promise<void> {
  const st = useStore.getState();
  if (st.inoculation?.running) return;
  st.setError(null);
  useStore.setState({
    inoculation: {
      running: true,
      handoff: { a: "INGESTING", b: "WAITING", mask_hex: null, block_ms: null, block_us: null },
      signature: null,
      neurons: 0,
      phase: "agent_a_ingest",
      message: "starting…",
      blocked: null,
      receiptIndex: null,
      controlMs: null,
      controlAllowed: null,
      offline: false,
    },
  });
  const stop = (msg: string) => {
    useStore.getState().setError(msg);
    useStore.setState((s) => ({ inoculation: s.inoculation ? { ...s.inoculation, running: false } : null }));
  };
  if (st.backend === "online") {
    try {
      await runInoculationDemo();
      return;
    } catch (e) {
      const network = e instanceof TypeError;
      if (!network || !allowOffline) return stop(network ? API_DOWN : (e as Error).message);
    }
  } else if (!allowOffline) {
    return stop(API_DOWN);
  }
  void simulateInoculation(deliver);
}

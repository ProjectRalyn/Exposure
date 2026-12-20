// Drop stale successes and errors independently for each query stream.
export function createLatestRequestGate() {
  const generations = new Map();
  return async function latest(key, run) {
    const id = (generations.get(key) || 0) + 1;
    generations.set(key, id);
    try {
      const value = await run();
      return generations.get(key) === id ? { current: true, value } : { current: false };
    } catch (error) {
      if (generations.get(key) !== id) return { current: false };
      throw error;
    }
  };
}

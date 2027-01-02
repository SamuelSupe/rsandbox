import { useCallback, useEffect, useRef, useState } from 'react';
import { describeError, isAbortError, isReachabilityError } from '../api/client';
import { usePolling } from '../state/polling';
import { useToast } from '../state/toast';

export interface UsePolledOpts<T> {
  initial: T;
  deps?: unknown[];
  enabled?: boolean;
  poll?: boolean;
  errorTitle?: string;
  dedupeKey?: string;
  notifyOnce?: boolean;
  trackUpdated?: boolean;
  reportReachability?: boolean;
  onSuccess?: (data: T) => void;
}

export function usePolledData<T>(
  fetcher: (signal: AbortSignal) => Promise<T>,
  opts: UsePolledOpts<T>,
) {
  const { tick, markUpdated, reportReachabilityFailure, reportReachabilitySuccess } = usePolling();
  const { pushError } = useToast();
  const [data, setData] = useState<T>(opts.initial);
  const [loading, setLoading] = useState(opts.enabled !== false);
  const [error, setError] = useState<string | null>(null);
  const [seq, setSeq] = useState(0);

  const fetcherRef = useRef(fetcher);
  fetcherRef.current = fetcher;
  const onSuccessRef = useRef(opts.onSuccess);
  onSuccessRef.current = opts.onSuccess;
  const hadErrRef = useRef(false);

  const reload = useCallback(() => setSeq((s) => s + 1), []);
  const enabled = opts.enabled !== false;
  const pollKey = opts.poll === false ? 0 : tick;

  useEffect(() => {
    if (!enabled) {
      setLoading(false);
      return;
    }
    const ac = new AbortController();
    setLoading(true);
    void fetcherRef
      .current(ac.signal)
      .then((res) => {
        if (ac.signal.aborted) return;
        setData(res);
        setError(null);
        hadErrRef.current = false;
        if (opts.trackUpdated !== false) markUpdated();
        if (opts.reportReachability !== false) reportReachabilitySuccess();
        onSuccessRef.current?.(res);
      })
      .catch((err) => {
        if (ac.signal.aborted || isAbortError(err)) return;
        setError(describeError(err));
        if (opts.reportReachability !== false && isReachabilityError(err)) reportReachabilityFailure(err);
        if (opts.errorTitle && (!opts.notifyOnce || !hadErrRef.current)) {
          hadErrRef.current = true;
          pushError(opts.errorTitle, err, opts.dedupeKey);
        }
      })
      .finally(() => {
        if (!ac.signal.aborted) setLoading(false);
      });
    return () => ac.abort();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [enabled, pollKey, seq, ...(opts.deps ?? [])]);

  return { data, setData, loading, error, reload };
}

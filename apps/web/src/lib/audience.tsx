import { createContext, useContext, useEffect, useState, type ReactNode } from 'react';

export type AudienceMode = 'simple' | 'technical';

interface AudienceContextValue {
  mode: AudienceMode;
  isSimple: boolean;
  setMode: (mode: AudienceMode) => void;
  toggleMode: () => void;
}

const AudienceContext = createContext<AudienceContextValue>({
  mode: 'simple',
  isSimple: true,
  setMode: () => {},
  toggleMode: () => {},
});

const STORAGE_KEY = 'quantafeed-audience-mode';

export function AudienceProvider({ children }: { children: ReactNode }) {
  const [mode, setMode] = useState<AudienceMode>(() => {
    try {
      const saved = localStorage.getItem(STORAGE_KEY);
      return saved === 'technical' ? 'technical' : 'simple';
    } catch {
      return 'simple';
    }
  });

  useEffect(() => {
    try {
      localStorage.setItem(STORAGE_KEY, mode);
    } catch {
      // ignore storage failures
    }
  }, [mode]);

  const toggleMode = () => setMode((m) => (m === 'simple' ? 'technical' : 'simple'));

  return (
    <AudienceContext.Provider value={{ mode, isSimple: mode === 'simple', setMode, toggleMode }}>
      {children}
    </AudienceContext.Provider>
  );
}

export function useAudience(): AudienceContextValue {
  return useContext(AudienceContext);
}

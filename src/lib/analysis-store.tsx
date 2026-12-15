// ============ 分析会话全局状态（Context + reducer）============
import { createContext, useContext, useMemo, useReducer, type ReactNode } from 'react';
import type { AnalysisSummary, PcapFrame, AnomalyPoint } from '@/types/pcap';
import { analyzePcap, parsePcap } from './pcap-parser';
import { buildSamplePcap } from './sample-data';

export interface AppState {
  summary: AnalysisSummary | null;
  frames: PcapFrame[];
  byIdx: Map<number, PcapFrame>;
  source: ArrayBuffer | null;
  selectedFlowId: string | null;
  selectedAnomalyId: string | null;
  parsing: boolean;
  parseError: string | null;
}

type Action =
  | { type: 'PARSE_START' }
  | { type: 'PARSE_DONE'; summary: AnalysisSummary; frames: PcapFrame[]; source: ArrayBuffer }
  | { type: 'PARSE_ERROR'; message: string }
  | { type: 'SELECT_FLOW'; id: string | null }
  | { type: 'SELECT_ANOMALY'; id: string | null };

const initial: AppState = {
  summary: null, frames: [], byIdx: new Map(), source: null,
  selectedFlowId: null, selectedAnomalyId: null, parsing: false, parseError: null,
};

function reducer(s: AppState, a: Action): AppState {
  switch (a.type) {
    case 'PARSE_START': return { ...s, parsing: true, parseError: null };
    case 'PARSE_DONE': {
      const byIdx = new Map(a.frames.map((f) => [f.index, f]));
      return {
        ...s, parsing: false, summary: a.summary, frames: a.frames, byIdx, source: a.source,
        selectedFlowId: a.summary.flows[0]?.id ?? null, selectedAnomalyId: null,
      };
    }
    case 'PARSE_ERROR': return { ...s, parsing: false, parseError: a.message };
    case 'SELECT_FLOW': return { ...s, selectedFlowId: a.id };
    case 'SELECT_ANOMALY': return { ...s, selectedAnomalyId: a.id };
  }
}

const Ctx = createContext<{ state: AppState; dispatch: (a: Action) => void } | null>(null);

export function AnalysisProvider({ children }: { children: ReactNode }) {
  const [state, dispatch] = useReducer(reducer, initial);
  const value = useMemo(() => ({ state, dispatch }), [state]);
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export function useAnalysis() {
  const v = useContext(Ctx);
  if (!v) throw new Error('useAnalysis must be inside AnalysisProvider');
  return v;
}

/** 读取并解析用户文件 */
export async function parseFile(file: File, dispatch: (a: Action) => void) {
  dispatch({ type: 'PARSE_START' });
  try {
    const buf = await file.arrayBuffer();
    const summary = analyzePcap(buf, file.name, file.size);
    const frames = parsePcap(buf).frames as PcapFrame[];
    dispatch({ type: 'PARSE_DONE', summary, frames, source: buf });
  } catch (e) {
    dispatch({ type: 'PARSE_ERROR', message: e instanceof Error ? e.message : String(e) });
  }
}

/** 演示数据 */
export function loadDemo(dispatch: (a: Action) => void) {
  dispatch({ type: 'PARSE_START' });
  try {
    const buf = buildSamplePcap();
    const summary = analyzePcap(buf, 'demo_office_5g.pcap', buf.byteLength);
    const frames = parsePcap(buf).frames as PcapFrame[];
    dispatch({ type: 'PARSE_DONE', summary, frames, source: buf });
  } catch (e) {
    dispatch({ type: 'PARSE_ERROR', message: e instanceof Error ? e.message : String(e) });
  }
}

export function anomalyById(list: AnomalyPoint[], id: string | null) {
  return list.find((a) => a.id === id) ?? null;
}

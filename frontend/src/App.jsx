import React, { useState, useEffect, useRef, useCallback, useMemo } from 'react';
import { Shield, AlertTriangle, Activity, Settings, Terminal, Play, Pause, Trash2, Zap, Database, Eye, EyeOff, Lock, Unlock, RefreshCw, ChevronRight, AlertCircle, CheckCircle } from 'lucide-react';
import axios from 'axios';

const MAX_DISPLAY_EVENTS = 500;
const BATCH_UPDATE_INTERVAL = 100;
const VIRTUAL_SCROLL_THRESHOLD = 100;
const EVENT_HEIGHT = 140;

function App() {
  const [allEvents, setAllEvents] = useState([]);
  const [anomalies, setAnomalies] = useState([]);
  const [policies, setPolicies] = useState([]);
  const [baselineStatus, setBaselineStatus] = useState({ 
    is_learning: true, 
    total_processes: 0 
  });
  const [wsConnected, setWsConnected] = useState(false);
  const [newCommand, setNewCommand] = useState('');
  const [activeTab, setActiveTab] = useState('events');
  const [stats, setStats] = useState({ total: 0, critical: 0, high: 0, blocked: 0, anomalies: 0 });
  const [isPaused, setIsPaused] = useState(false);
  const [scrollTop, setScrollTop] = useState(0);
  const [containerHeight, setContainerHeight] = useState(600);
  const [expandedAnomaly, setExpandedAnomaly] = useState(null);
  const [blockingInProgress, setBlockingInProgress] = useState(null);
  
  const wsRef = useRef(null);
  const containerRef = useRef(null);
  const eventBufferRef = useRef([]);
  const anomalyBufferRef = useRef([]);
  const batchTimerRef = useRef(null);
  const statsRef = useRef({ total: 0, critical: 0, high: 0, blocked: 0, anomalies: 0 });

  const visibleRange = useMemo(() => {
    const start = Math.floor(scrollTop / EVENT_HEIGHT);
    const visibleCount = Math.ceil(containerHeight / EVENT_HEIGHT) + 5;
    return { start, end: start + visibleCount };
  }, [scrollTop, containerHeight]);

  const virtualizedEvents = useMemo(() => {
    if (allEvents.length <= VIRTUAL_SCROLL_THRESHOLD) {
      return allEvents;
    }
    return allEvents.slice(visibleRange.start, visibleRange.end);
  }, [allEvents, visibleRange]);

  const totalHeight = useMemo(() => {
    return Math.max(allEvents.length * EVENT_HEIGHT, containerHeight);
  }, [allEvents.length, containerHeight]);

  useEffect(() => {
    connectWebSocket();
    fetchPolicies();
    fetchStats();
    fetchBaselineStatus();

    const timer = setInterval(fetchStats, 2000);
    const baselineTimer = setInterval(fetchBaselineStatus, 5000);
    
    return () => {
      if (wsRef.current) {
        wsRef.current.close();
      }
      if (batchTimerRef.current) {
        clearTimeout(batchTimerRef.current);
      }
      clearInterval(timer);
      clearInterval(baselineTimer);
    };
  }, []);

  useEffect(() => {
    if (containerRef.current) {
      setContainerHeight(containerRef.current.clientHeight);
    }
  }, [activeTab]);

  useEffect(() => {
    return () => {
      if (batchTimerRef.current) {
        clearTimeout(batchTimerRef.current);
      }
    };
  }, []);

  const processEventBuffer = useCallback(() => {
    if (eventBufferRef.current.length === 0 || isPaused) {
      batchTimerRef.current = setTimeout(processEventBuffer, BATCH_UPDATE_INTERVAL);
      return;
    }

    const buffer = eventBufferRef.current;
    eventBufferRef.current = [];

    setAllEvents(prev => {
      const newEvents = [...buffer, ...prev];
      if (newEvents.length > MAX_DISPLAY_EVENTS) {
        return newEvents.slice(0, MAX_DISPLAY_EVENTS);
      }
      return newEvents;
    });

    batchTimerRef.current = setTimeout(processEventBuffer, BATCH_UPDATE_INTERVAL);
  }, [isPaused]);

  const processAnomalyBuffer = useCallback(() => {
    if (anomalyBufferRef.current.length === 0 || isPaused) {
      return;
    }

    const buffer = anomalyBufferRef.current;
    anomalyBufferRef.current = [];

    setAnomalies(prev => {
      const newAnomalies = [...buffer, ...prev];
      if (newAnomalies.length > 100) {
        return newAnomalies.slice(0, 100);
      }
      return newAnomalies;
    });
  }, [isPaused]);

  const connectWebSocket = () => {
    const ws = new WebSocket('ws://localhost:8080/ws');

    ws.onopen = () => {
      console.log('WebSocket connected');
      setWsConnected(true);
      processEventBuffer();
    };

    ws.onmessage = (event) => {
      try {
        const data = JSON.parse(event.data);
        
        if (data.type === 'batch' && data.events) {
          eventBufferRef.current = [...data.events, ...eventBufferRef.current];
          
          if (data.stats) {
            statsRef.current = data.stats;
            setStats(data.stats);
          }
        } else if (data.type === 'anomalies' && data.anomalies) {
          anomalyBufferRef.current = [...data.anomalies, ...anomalyBufferRef.current];
          processAnomalyBuffer();
        }
      } catch (error) {
        console.error('Failed to parse WebSocket message:', error);
      }
    };

    ws.onclose = () => {
      console.log('WebSocket disconnected, retrying...');
      setWsConnected(false);
      setTimeout(connectWebSocket, 3000);
    };

    ws.onerror = (error) => {
      console.error('WebSocket error:', error);
    };

    wsRef.current = ws;
  };

  const fetchStats = async () => {
    try {
      const response = await axios.get('http://localhost:8080/api/stats');
      setStats(response.data);
      statsRef.current = response.data;
    } catch (error) {
      console.error('Failed to fetch stats:', error);
    }
  };

  const fetchBaselineStatus = async () => {
    try {
      const response = await axios.get('http://localhost:8080/api/baseline/status');
      setBaselineStatus(response.data);
    } catch (error) {
      console.error('Failed to fetch baseline status:', error);
    }
  };

  const handleScroll = useCallback((e) => {
    setScrollTop(e.target.scrollTop);
  }, []);

  const fetchPolicies = async () => {
    try {
      const response = await axios.get('http://localhost:8080/api/policies');
      setPolicies(response.data);
    } catch (error) {
      console.error('Failed to fetch policies:', error);
    }
  };

  const addPolicy = async (e) => {
    e.preventDefault();
    if (!newCommand.trim()) return;

    try {
      await axios.post('http://localhost:8080/api/policies', { command: newCommand.trim() });
      setNewCommand('');
      fetchPolicies();
    } catch (error) {
      console.error('Failed to add policy:', error);
    }
  };

  const togglePolicy = async (command, enabled) => {
    try {
      const action = enabled ? 'disable' : 'enable';
      await axios.post(`http://localhost:8080/api/policies/${command}/${action}`);
      fetchPolicies();
    } catch (error) {
      console.error('Failed to toggle policy:', error);
    }
  };

  const deletePolicy = async (command) => {
    try {
      await axios.delete(`http://localhost:8080/api/policies/${command}`);
      fetchPolicies();
    } catch (error) {
      console.error('Failed to delete policy:', error);
    }
  };

  const blockAnomaly = async (anomaly) => {
    const command = anomaly.argv && anomaly.argv.length > 0 ? anomaly.argv[0] : anomaly.comm;
    if (!command) return;

    setBlockingInProgress(anomaly.id);
    try {
      await axios.post('http://localhost:8080/api/baseline/block-anomaly', { command });
      fetchPolicies();
    } catch (error) {
      console.error('Failed to block anomaly:', error);
    } finally {
      setBlockingInProgress(null);
    }
  };

  const stopLearning = async () => {
    try {
      await axios.post('http://localhost:8080/api/baseline/stop');
      fetchBaselineStatus();
    } catch (error) {
      console.error('Failed to stop learning:', error);
    }
  };

  const resetLearning = async () => {
    try {
      await axios.post('http://localhost:8080/api/baseline/reset');
      fetchBaselineStatus();
      setAnomalies([]);
    } catch (error) {
      console.error('Failed to reset learning:', error);
    }
  };

  const clearEvents = () => {
    setAllEvents([]);
    eventBufferRef.current = [];
  };

  const clearAnomalies = () => {
    setAnomalies([]);
    anomalyBufferRef.current = [];
  };

  const getSeverityColor = (severity) => {
    switch (severity) {
      case 'critical': return 'bg-red-500/20 border-red-500 text-red-400';
      case 'high': return 'bg-orange-500/20 border-orange-500 text-orange-400';
      case 'warning': return 'bg-yellow-500/20 border-yellow-500 text-yellow-400';
      default: return 'bg-blue-500/20 border-blue-500 text-blue-400';
    }
  };

  const getSeverityBadge = (severity) => {
    switch (severity) {
      case 'critical': return 'bg-red-500';
      case 'high': return 'bg-orange-500';
      case 'warning': return 'bg-yellow-500';
      default: return 'bg-blue-500';
    }
  };

  const getSyscallName = (nr) => {
    switch (nr) {
      case 59: return 'execve';
      case 101: return 'ptrace';
      default: return `sys_${nr}`;
    }
  };

  const ProcessChain = ({ chain }) => {
    if (!chain || chain.length === 0) return null;
    
    return (
      <div className="flex flex-wrap items-center gap-1 mt-2 p-2 bg-slate-800/50 rounded">
        <span className="text-xs text-slate-400 mr-2">进程链:</span>
        {chain.map((proc, idx) => (
          <React.Fragment key={idx}>
            <span className="px-2 py-1 bg-slate-700 rounded text-xs font-mono text-emerald-400">
              {proc}
            </span>
            {idx < chain.length - 1 && (
              <ChevronRight className="w-3 h-3 text-slate-500" />
            )}
          </React.Fragment>
        ))}
      </div>
    );
  };

  const EventCard = React.memo(({ event, style }) => (
    <div 
      style={style}
      className={`event-card p-4 rounded-lg border ${getSeverityColor(event.severity)} ${
        event.is_anomaly ? 'ring-2 ring-red-500 ring-opacity-50' : ''
      }`}
    >
      <div className="flex items-start justify-between mb-2">
        <div className="flex items-center gap-3 flex-wrap">
          <span className={`px-2 py-1 text-xs font-bold rounded text-white ${getSeverityBadge(event.severity)}`}>
            {event.severity?.toUpperCase()}
          </span>
          <span className="font-mono text-sm">
            {getSyscallName(event.syscall_nr)}
          </span>
          {event.blocked && (
            <span className="px-2 py-1 text-xs font-bold rounded bg-yellow-500 text-white flex items-center gap-1">
              <Lock className="w-3 h-3" />
              已拦截
            </span>
          )}
          {event.is_anomaly && (
            <span className="px-2 py-1 text-xs font-bold rounded bg-red-600 text-white flex items-center gap-1">
              <AlertTriangle className="w-3 h-3" />
              异常检测
            </span>
          )}
          <span className="text-xs text-gray-500">#{event.id}</span>
        </div>
        <span className="text-xs opacity-70">{event.time}</span>
      </div>
      <div className="grid grid-cols-2 gap-4 text-sm mb-2">
        <div>
          <span className="opacity-70">进程:</span>
          <span className="ml-2 font-mono">{event.comm}</span>
        </div>
        <div>
          <span className="opacity-70">PID:</span>
          <span className="ml-2 font-mono">{event.pid}</span>
        </div>
        <div>
          <span className="opacity-70">PPID:</span>
          <span className="ml-2 font-mono">{event.ppid}</span>
        </div>
        <div>
          <span className="opacity-70">UID:</span>
          <span className="ml-2 font-mono">{event.uid}</span>
        </div>
      </div>
      {event.argv && event.argv.length > 0 && (
        <div className="p-3 bg-black/30 rounded font-mono text-sm overflow-x-auto">
          <span className="opacity-70">命令:</span> {event.argv.join(' ')}
        </div>
      )}
      {event.anomaly_reason && (
        <div className="mt-2 p-2 bg-red-500/10 rounded text-sm text-red-400 flex items-center gap-2">
          <AlertCircle className="w-4 h-4" />
          {event.anomaly_reason}
        </div>
      )}
    </div>
  ));

  const AnomalyCard = React.memo(({ anomaly, isExpanded, onToggle, onBlock, isBlocking }) => {
    const command = anomaly.argv && anomaly.argv.length > 0 ? anomaly.argv[0] : anomaly.comm;
    const isBlocked = policies.some(p => p.command === command && p.enabled);
    
    return (
      <div className={`p-4 rounded-lg border ${
        anomaly.risk_level === 'critical' ? 'bg-red-500/10 border-red-500' :
        anomaly.risk_level === 'high' ? 'bg-orange-500/10 border-orange-500' :
        'bg-yellow-500/10 border-yellow-500'
      }`}>
        <div className="flex items-start justify-between mb-3">
          <div className="flex items-center gap-3 flex-wrap">
            <span className={`px-2 py-1 text-xs font-bold rounded text-white ${
              anomaly.risk_level === 'critical' ? 'bg-red-500' :
              anomaly.risk_level === 'high' ? 'bg-orange-500' : 'bg-yellow-500'
            }`}>
              {anomaly.risk_level?.toUpperCase()}
            </span>
            <span className="font-mono text-sm text-slate-300">
              {getSyscallName(anomaly.syscall_nr)}
            </span>
            <span className="text-xs text-slate-500">
              置信度: {Math.round((anomaly.anomaly_score || 0) * 100)}%
            </span>
          </div>
          <button
            onClick={onToggle}
            className="p-1 hover:bg-slate-700 rounded transition-colors"
          >
            {isExpanded ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
          </button>
        </div>

        <div className="mb-3">
          <div className="p-3 bg-black/30 rounded font-mono text-sm">
            <span className="text-slate-400">{command}</span>
            {anomaly.argv && anomaly.argv.slice(1).join(' ')}
          </div>
        </div>

        {isExpanded && (
          <>
            <div className="grid grid-cols-2 gap-3 text-sm mb-3">
              <div className="flex items-center gap-2">
                <span className="text-slate-400">PID:</span>
                <span className="font-mono">{anomaly.pid}</span>
              </div>
              <div className="flex items-center gap-2">
                <span className="text-slate-400">PPID:</span>
                <span className="font-mono">{anomaly.ppid}</span>
              </div>
              <div className="flex items-center gap-2">
                <span className="text-slate-400">UID:</span>
                <span className="font-mono">{anomaly.uid}</span>
              </div>
              <div className="flex items-center gap-2">
                <span className="text-slate-400">时间:</span>
                <span className="font-mono text-xs">{anomaly.time}</span>
              </div>
            </div>

            <ProcessChain chain={anomaly.process_chain} />

            {anomaly.anomaly_reason && (
              <div className="mt-3 p-2 bg-red-500/10 rounded text-sm text-red-400 flex items-start gap-2">
                <AlertTriangle className="w-4 h-4 mt-0.5 flex-shrink-0" />
                <div>
                  <span className="font-medium">检测原因:</span>
                  <span className="ml-2">{anomaly.anomaly_reason}</span>
                </div>
              </div>
            )}
          </>
        )}

        <div className="mt-3 flex items-center justify-between">
          {isBlocked ? (
            <span className="flex items-center gap-2 text-emerald-400 text-sm">
              <CheckCircle className="w-4 h-4" />
              已加入阻断策略
            </span>
          ) : (
            <button
              onClick={() => onBlock(anomaly)}
              disabled={isBlocking}
              className="flex items-center gap-2 px-3 py-1.5 bg-red-500 hover:bg-red-600 disabled:bg-red-800 text-white text-sm font-medium rounded transition-colors"
            >
              {isBlocking ? (
                <>
                  <RefreshCw className="w-4 h-4 animate-spin" />
                  处理中...
                </>
              ) : (
                <>
                  <Shield className="w-4 h-4" />
                  一键阻断
                </>
              )}
            </button>
          )}
        </div>
      </div>
    );
  });

  return (
    <div className="min-h-screen bg-slate-900">
      <header className="bg-slate-800 border-b border-slate-700 px-6 py-4">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-3">
            <div className="p-2 bg-emerald-500/20 rounded-lg">
              <Shield className="w-8 h-8 text-emerald-400" />
            </div>
            <div>
              <h1 className="text-xl font-bold text-white">容器安全监控平台</h1>
              <p className="text-sm text-slate-400">Container Security Monitor with Anomaly Detection</p>
            </div>
          </div>
          <div className="flex items-center gap-6">
            <div className="flex items-center gap-2 text-sm text-slate-400">
              <Database className="w-4 h-4" />
              <span>缓存: {allEvents.length}/{MAX_DISPLAY_EVENTS}</span>
            </div>
            <div className="flex items-center gap-2 text-sm">
              <Zap className={`w-4 h-4 ${baselineStatus.is_learning ? 'text-yellow-400 animate-pulse' : 'text-emerald-400'}`} />
              <span className={baselineStatus.is_learning ? 'text-yellow-400' : 'text-emerald-400'}>
                {baselineStatus.is_learning ? '基线学习中' : '检测运行中'}
              </span>
              <span className="text-slate-500">
                ({baselineStatus.total_processes} 个进程)
              </span>
            </div>
            <div className="flex items-center gap-2">
              <div className={`w-2 h-2 rounded-full ${wsConnected ? 'bg-emerald-500' : 'bg-red-500'}`}></div>
              <span className="text-sm text-slate-400">
                {wsConnected ? '实时监控中' : '连接断开'}
              </span>
            </div>
          </div>
        </div>
      </header>

      <div className="p-6">
        <div className="grid grid-cols-5 gap-4 mb-6">
          <div className="bg-slate-800 rounded-xl p-4 border border-slate-700">
            <div className="flex items-center gap-3">
              <div className="p-2 bg-blue-500/20 rounded-lg">
                <Activity className="w-5 h-5 text-blue-400" />
              </div>
              <div>
                <p className="text-2xl font-bold text-white">{stats.total?.toLocaleString() || 0}</p>
                <p className="text-sm text-slate-400">总事件数</p>
              </div>
            </div>
          </div>
          <div className="bg-slate-800 rounded-xl p-4 border border-slate-700">
            <div className="flex items-center gap-3">
              <div className="p-2 bg-red-500/20 rounded-lg">
                <AlertTriangle className="w-5 h-5 text-red-400" />
              </div>
              <div>
                <p className="text-2xl font-bold text-white">{stats.critical?.toLocaleString() || 0}</p>
                <p className="text-sm text-slate-400">严重告警</p>
              </div>
            </div>
          </div>
          <div className="bg-slate-800 rounded-xl p-4 border border-slate-700">
            <div className="flex items-center gap-3">
              <div className="p-2 bg-orange-500/20 rounded-lg">
                <AlertTriangle className="w-5 h-5 text-orange-400" />
              </div>
              <div>
                <p className="text-2xl font-bold text-white">{stats.high?.toLocaleString() || 0}</p>
                <p className="text-sm text-slate-400">高危事件</p>
              </div>
            </div>
          </div>
          <div className="bg-slate-800 rounded-xl p-4 border border-slate-700">
            <div className="flex items-center gap-3">
              <div className="p-2 bg-rose-500/20 rounded-lg">
                <Zap className="w-5 h-5 text-rose-400" />
              </div>
              <div>
                <p className="text-2xl font-bold text-white">{stats.anomalies?.toLocaleString() || 0}</p>
                <p className="text-sm text-slate-400">异常检测</p>
              </div>
            </div>
          </div>
          <div className="bg-slate-800 rounded-xl p-4 border border-slate-700">
            <div className="flex items-center gap-3">
              <div className="p-2 bg-yellow-500/20 rounded-lg">
                <Shield className="w-5 h-5 text-yellow-400" />
              </div>
              <div>
                <p className="text-2xl font-bold text-white">{stats.blocked?.toLocaleString() || 0}</p>
                <p className="text-sm text-slate-400">已拦截</p>
              </div>
            </div>
          </div>
        </div>

        <div className="flex gap-4 mb-6">
          <button
            onClick={() => setActiveTab('events')}
            className={`flex items-center gap-2 px-4 py-2 rounded-lg font-medium transition-colors ${
              activeTab === 'events'
                ? 'bg-emerald-500 text-white'
                : 'bg-slate-800 text-slate-400 hover:text-white'
            }`}
          >
            <Terminal className="w-4 h-4" />
            实时事件流
          </button>
          <button
            onClick={() => setActiveTab('anomalies')}
            className={`flex items-center gap-2 px-4 py-2 rounded-lg font-medium transition-colors relative ${
              activeTab === 'anomalies'
                ? 'bg-emerald-500 text-white'
                : 'bg-slate-800 text-slate-400 hover:text-white'
            }`}
          >
            <AlertTriangle className="w-4 h-4" />
            异常检测
            {anomalies.length > 0 && (
              <span className="absolute -top-1 -right-1 w-5 h-5 bg-red-500 rounded-full text-xs flex items-center justify-center text-white">
                {anomalies.length}
              </span>
            )}
          </button>
          <button
            onClick={() => setActiveTab('baseline')}
            className={`flex items-center gap-2 px-4 py-2 rounded-lg font-medium transition-colors ${
              activeTab === 'baseline'
                ? 'bg-emerald-500 text-white'
                : 'bg-slate-800 text-slate-400 hover:text-white'
            }`}
          >
            <Activity className="w-4 h-4" />
            基线管理
          </button>
          <button
            onClick={() => setActiveTab('policies')}
            className={`flex items-center gap-2 px-4 py-2 rounded-lg font-medium transition-colors ${
              activeTab === 'policies'
                ? 'bg-emerald-500 text-white'
                : 'bg-slate-800 text-slate-400 hover:text-white'
            }`}
          >
            <Settings className="w-4 h-4" />
            阻断策略
          </button>
        </div>

        {activeTab === 'events' && (
          <div className="bg-slate-800 rounded-xl border border-slate-700 overflow-hidden">
            <div className="px-6 py-4 border-b border-slate-700 flex items-center justify-between">
              <div>
                <h2 className="text-lg font-semibold text-white">安全事件实时流</h2>
                <p className="text-sm text-slate-400">
                  监控容器内的系统调用和敏感操作
                </p>
              </div>
              <div className="flex gap-3">
                <button
                  onClick={() => setIsPaused(!isPaused)}
                  className={`flex items-center gap-2 px-4 py-2 rounded-lg font-medium transition-colors ${
                    isPaused 
                      ? 'bg-orange-500 hover:bg-orange-600 text-white' 
                      : 'bg-slate-700 hover:bg-slate-600 text-slate-300'
                  }`}
                >
                  {isPaused ? <Play className="w-4 h-4" /> : <Pause className="w-4 h-4" />}
                  {isPaused ? '继续' : '暂停'}
                </button>
                <button
                  onClick={clearEvents}
                  className="flex items-center gap-2 px-4 py-2 bg-red-500/20 hover:bg-red-500/30 text-red-400 rounded-lg font-medium transition-colors"
                >
                  <Trash2 className="w-4 h-4" />
                  清空
                </button>
              </div>
            </div>
            <div 
              ref={containerRef}
              className="h-[600px] overflow-y-auto p-4"
              onScroll={handleScroll}
              style={{ position: 'relative' }}
            >
              {allEvents.length === 0 ? (
                <div className="flex flex-col items-center justify-center h-full text-slate-500">
                  <Activity className="w-12 h-12 mb-4" />
                  <p>等待事件...</p>
                  <p className="text-sm">在容器内执行命令即可触发事件</p>
                </div>
              ) : allEvents.length <= VIRTUAL_SCROLL_THRESHOLD ? (
                <div className="space-y-3">
                  {allEvents.map((event) => (
                    <EventCard key={event.id || event.timestamp} event={event} />
                  ))}
                </div>
              ) : (
                <div style={{ height: totalHeight, position: 'relative' }}>
                  <div 
                    style={{ 
                      position: 'absolute', 
                      top: visibleRange.start * EVENT_HEIGHT,
                      left: 0,
                      right: 0,
                      padding: '0 0.75rem'
                    }}
                  >
                    {virtualizedEvents.map((event) => (
                      <div key={event.id || event.timestamp} style={{ marginBottom: '0.75rem' }}>
                        <EventCard event={event} />
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          </div>
        )}

        {activeTab === 'anomalies' && (
          <div className="bg-slate-800 rounded-xl border border-slate-700 overflow-hidden">
            <div className="px-6 py-4 border-b border-slate-700 flex items-center justify-between">
              <div>
                <h2 className="text-lg font-semibold text-white">异常检测告警</h2>
                <p className="text-sm text-slate-400">
                  基于进程行为基线的异常检测结果
                </p>
              </div>
              <button
                onClick={clearAnomalies}
                className="flex items-center gap-2 px-4 py-2 bg-red-500/20 hover:bg-red-500/30 text-red-400 rounded-lg font-medium transition-colors"
              >
                <Trash2 className="w-4 h-4" />
                清空告警
              </button>
            </div>
            <div className="h-[600px] overflow-y-auto p-4">
              {anomalies.length === 0 ? (
                <div className="flex flex-col items-center justify-center h-full text-slate-500">
                  <CheckCircle className="w-12 h-12 mb-4 text-emerald-500" />
                  <p className="text-emerald-400">暂无异常告警</p>
                  <p className="text-sm mt-2">系统正在学习和监控进程行为...</p>
                </div>
              ) : (
                <div className="space-y-4">
                  {anomalies.map((anomaly) => (
                    <AnomalyCard
                      key={anomaly.id || anomaly.timestamp}
                      anomaly={anomaly}
                      isExpanded={expandedAnomaly === anomaly.id}
                      onToggle={() => setExpandedAnomaly(expandedAnomaly === anomaly.id ? null : anomaly.id)}
                      onBlock={blockAnomaly}
                      isBlocking={blockingInProgress === anomaly.id}
                    />
                  ))}
                </div>
              )}
            </div>
          </div>
        )}

        {activeTab === 'baseline' && (
          <div className="bg-slate-800 rounded-xl border border-slate-700 overflow-hidden">
            <div className="px-6 py-4 border-b border-slate-700">
              <h2 className="text-lg font-semibold text-white">进程行为基线管理</h2>
              <p className="text-sm text-slate-400">
                学习正常进程行为，建立安全基线
              </p>
            </div>
            <div className="p-6">
              <div className="grid grid-cols-2 gap-6 mb-6">
                <div className="bg-slate-900/50 rounded-lg p-4 border border-slate-700">
                  <h3 className="text-sm font-medium text-slate-300 mb-3">基线状态</h3>
                  <div className="space-y-3">
                    <div className="flex items-center justify-between">
                      <span className="text-slate-400">学习状态</span>
                      <span className={`flex items-center gap-2 px-2 py-1 rounded text-sm ${
                        baselineStatus.is_learning ? 'bg-yellow-500/20 text-yellow-400' : 'bg-emerald-500/20 text-emerald-400'
                      }`}>
                        {baselineStatus.is_learning ? (
                          <><RefreshCw className="w-3 h-3 animate-spin" /> 学习中</>
                        ) : (
                          <><CheckCircle className="w-3 h-3" /> 检测中</>
                        )}
                      </span>
                    </div>
                    <div className="flex items-center justify-between">
                      <span className="text-slate-400">已学习进程</span>
                      <span className="font-mono text-white">{baselineStatus.total_processes}</span>
                    </div>
                    <div className="flex items-center justify-between">
                      <span className="text-slate-400">学习时长</span>
                      <span className="font-mono text-white">{baselineStatus.learn_duration || '10分钟'}</span>
                    </div>
                  </div>
                </div>

                <div className="bg-slate-900/50 rounded-lg p-4 border border-slate-700">
                  <h3 className="text-sm font-medium text-slate-300 mb-3">操作控制</h3>
                  <div className="space-y-3">
                    <button
                      onClick={stopLearning}
                      disabled={!baselineStatus.is_learning}
                      className="w-full flex items-center justify-center gap-2 px-4 py-2 bg-orange-500/20 hover:bg-orange-500/30 disabled:bg-slate-700 disabled:text-slate-500 text-orange-400 disabled:cursor-not-allowed rounded-lg font-medium transition-colors"
                    >
                      <Pause className="w-4 h-4" />
                      停止学习，开始检测
                    </button>
                    <button
                      onClick={resetLearning}
                      className="w-full flex items-center justify-center gap-2 px-4 py-2 bg-red-500/20 hover:bg-red-500/30 text-red-400 rounded-lg font-medium transition-colors"
                    >
                      <RefreshCw className="w-4 h-4" />
                      重置基线，重新学习
                    </button>
                  </div>
                </div>
              </div>

              <div className="bg-slate-900/50 rounded-lg p-4 border border-slate-700">
                <h3 className="text-sm font-medium text-slate-300 mb-3">检测逻辑说明</h3>
                <div className="space-y-2 text-sm text-slate-400">
                  <p className="flex items-start gap-2">
                    <span className="text-emerald-400">•</span>
                    <span>系统启动后会学习 10 分钟的正常进程行为作为基线</span>
                  </p>
                  <p className="flex items-start gap-2">
                    <span className="text-emerald-400">•</span>
                    <span>学习期间收集进程执行频率、父进程关系、运行用户等特征</span>
                  </p>
                  <p className="flex items-start gap-2">
                    <span className="text-emerald-400">•</span>
                    <span>学习完成后，任何偏离基线的行为都会标记为异常</span>
                  </p>
                  <p className="flex items-start gap-2">
                    <span className="text-emerald-400">•</span>
                    <span>异常分数超过 70% 会触发告警，支持一键阻断</span>
                  </p>
                </div>
              </div>
            </div>
          </div>
        )}

        {activeTab === 'policies' && (
          <div className="bg-slate-800 rounded-xl border border-slate-700 overflow-hidden">
            <div className="px-6 py-4 border-b border-slate-700">
              <h2 className="text-lg font-semibold text-white">阻断策略管理</h2>
              <p className="text-sm text-slate-400">配置容器内禁止执行的命令</p>
            </div>
            <div className="p-6">
              <form onSubmit={addPolicy} className="flex gap-3 mb-6">
                <input
                  type="text"
                  value={newCommand}
                  onChange={(e) => setNewCommand(e.target.value)}
                  placeholder="输入要阻断的命令（如: curl, wget）"
                  className="flex-1 px-4 py-3 bg-slate-900 border border-slate-600 rounded-lg text-white placeholder-slate-500 focus:outline-none focus:border-emerald-500"
                />
                <button
                  type="submit"
                  className="px-6 py-3 bg-emerald-500 hover:bg-emerald-600 text-white font-medium rounded-lg transition-colors"
                >
                  添加策略
                </button>
              </form>

              <div className="space-y-3">
                {policies.length === 0 ? (
                  <div className="text-center py-12 text-slate-500">
                    <Settings className="w-12 h-12 mx-auto mb-4" />
                    <p>暂无阻断策略</p>
                    <p className="text-sm">添加命令以阻断其在容器内执行</p>
                  </div>
                ) : (
                  policies.map((policy, index) => (
                    <div
                      key={index}
                      className="flex items-center justify-between p-4 bg-slate-900 rounded-lg border border-slate-700"
                    >
                      <div className="flex items-center gap-4">
                        <div className={`p-2 rounded-lg ${policy.enabled ? 'bg-red-500/20' : 'bg-slate-700'}`}>
                          {policy.enabled ? (
                            <Lock className="w-5 h-5 text-red-400" />
                          ) : (
                            <Unlock className="w-5 h-5 text-slate-500" />
                          )}
                        </div>
                        <div>
                          <p className="font-medium text-white font-mono">{policy.command}</p>
                          <p className="text-xs text-slate-500">创建于: {policy.created_at}</p>
                        </div>
                      </div>
                      <div className="flex items-center gap-2">
                        <span className={`px-2 py-1 text-xs font-medium rounded ${
                          policy.enabled ? 'bg-red-500/20 text-red-400' : 'bg-slate-700 text-slate-500'
                        }`}>
                          {policy.enabled ? '已启用' : '已禁用'}
                        </span>
                        <button
                          onClick={() => togglePolicy(policy.command, policy.enabled)}
                          className="p-2 rounded-lg hover:bg-slate-700 transition-colors"
                          title={policy.enabled ? '禁用' : '启用'}
                        >
                          {policy.enabled ? (
                            <Pause className="w-4 h-4 text-slate-400" />
                          ) : (
                            <Play className="w-4 h-4 text-emerald-400" />
                          )}
                        </button>
                        <button
                          onClick={() => deletePolicy(policy.command)}
                          className="p-2 rounded-lg hover:bg-red-500/20 transition-colors"
                          title="删除"
                        >
                          <Trash2 className="w-4 h-4 text-red-400" />
                        </button>
                      </div>
                    </div>
                  ))
                )}
              </div>

              <div className="mt-6 p-4 bg-slate-900/50 rounded-lg border border-slate-700">
                <h3 className="text-sm font-medium text-slate-300 mb-2">建议阻断的危险命令:</h3>
                <div className="flex flex-wrap gap-2">
                  {['curl', 'wget', 'nc', 'netcat', 'ncat', 'bash', 'sh', 'zsh'].map((cmd) => (
                    <button
                      key={cmd}
                      onClick={() => setNewCommand(cmd)}
                      className="px-3 py-1 text-sm bg-slate-700 hover:bg-slate-600 rounded-full text-slate-300 transition-colors"
                    >
                      {cmd}
                    </button>
                  ))}
                </div>
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}

export default App;

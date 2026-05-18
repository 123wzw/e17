package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/perf"
	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
)

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go bpf bpf/syscall_monitor.c -- -I./bpf

const (
	TASK_COMM_LEN     = 16
	MAX_ARG_LEN       = 256
	MAX_ARGS          = 20
	PERF_BUFFER_SIZE  = 128 * 1024 * 1024
	EVENT_BATCH_SIZE  = 100
	EVENT_BATCH_DELAY = 50 * time.Millisecond
	MAX_EVENTS_CACHE  = 10000
	BASELINE_LEARN_DURATION = 10 * time.Minute
	ANOMALY_SCORE_THRESHOLD = 0.7
)

type Event struct {
	PID         uint32   `json:"pid"`
	PPID        uint32   `json:"ppid"`
	UID         uint32   `json:"uid"`
	GID         uint32   `json:"gid"`
	Comm        string   `json:"comm"`
	SyscallNr   int32    `json:"syscall_nr"`
	Timestamp   uint64   `json:"timestamp"`
	Argv        []string `json:"argv"`
	Blocked     bool     `json:"blocked"`
	Time        string   `json:"time"`
	ContainerID string   `json:"container_id,omitempty"`
	Severity    string   `json:"severity"`
	ID          int64    `json:"id"`
	IsAnomaly   bool     `json:"is_anomaly,omitempty"`
	AnomalyScore float64 `json:"anomaly_score,omitempty"`
	AnomalyReason string `json:"anomaly_reason,omitempty"`
}

type Policy struct {
	Command   string `json:"command"`
	Enabled   bool   `json:"enabled"`
	CreatedAt string `json:"created_at"`
}

type ProcessBaseline struct {
	Command       string            `json:"command"`
	Frequency     int               `json:"frequency"`
	FirstSeen     time.Time         `json:"first_seen"`
	LastSeen      time.Time         `json:"last_seen"`
	ParentProcess map[string]int    `json:"parent_processes"`
	ChildProcess  map[string]int    `json:"child_processes"`
	AvgUID        map[uint32]int    `json:"avg_uid"`
}

type BaselineStatus struct {
	IsLearning   bool      `json:"is_learning"`
	LearningStart time.Time `json:"learning_start"`
	LearningEnd  time.Time `json:"learning_end,omitempty"`
	TotalProcesses int     `json:"total_processes"`
}

type AnomalyEvent struct {
	Event
	ProcessChain []string `json:"process_chain"`
	RiskLevel    string   `json:"risk_level"`
}

type Client struct {
	conn *websocket.Conn
	send chan []byte
}

var (
	upgrader = websocket.Upgrader{
		CheckOrigin: func(r *http.Request) bool { return true },
		ReadBufferSize:  1024 * 1024,
		WriteBufferSize: 1024 * 1024,
	}
	clients        = make(map[*Client]bool)
	clientsMux     sync.RWMutex
	events         = make(chan Event, 10000)
	anomalyEvents  = make(chan AnomalyEvent, 1000)
	policies       = make(map[string]Policy)
	policiesMux    sync.RWMutex
	bpfObjects     *bpfObjects
	eventCounter   int64
	statsMu        sync.RWMutex
	currentStats   = struct {
		Total     int64 `json:"total"`
		Critical  int64 `json:"critical"`
		High      int64 `json:"high"`
		Blocked   int64 `json:"blocked"`
		Anomalies int64 `json:"anomalies"`
	}{}
	
	baseline       = make(map[string]*ProcessBaseline)
	baselineMux    sync.RWMutex
	baselineStatus = BaselineStatus{
		IsLearning: true,
		LearningStart: time.Now(),
	}
	
	processCache   = make(map[uint32]string)
	processCacheMux sync.RWMutex
)

func getKernelVersion() (int, int, error) {
	utsname := syscall.Utsname{}
	if err := syscall.Uname(&utsname); err != nil {
		return 0, 0, err
	}
	
	release := string(utsname.Release[:])
	parts := strings.SplitN(release, ".", 3)
	if len(parts) < 2 {
		return 0, 0, fmt.Errorf("invalid kernel version: %s", release)
	}
	
	major, err := strconv.Atoi(parts[0])
	if err != nil {
		return 0, 0, err
	}
	
	minor, err := strconv.Atoi(parts[1])
	if err != nil {
		return 0, 0, err
	}
	
	return major, minor, nil
}

func checkKernelCompatibility() error {
	major, minor, err := getKernelVersion()
	if err != nil {
		return fmt.Errorf("failed to get kernel version: %w", err)
	}
	
	log.Printf("Detected kernel version: %d.%d", major, minor)
	
	if major < 4 || (major == 4 && minor < 15) {
		return fmt.Errorf("kernel version %d.%d is too old, required at least 4.15", major, minor)
	}
	
	if major < 5 || (major == 5 && minor < 4) {
		log.Printf("Warning: kernel version %d.%d may have limited eBPF support", major, minor)
	}
	
	return nil
}

func main() {
	runtime.GOMAXPROCS(runtime.NumCPU())
	
	if err := checkKernelCompatibility(); err != nil {
		log.Printf("Kernel warning: %v", err)
	}
	
	if err := loadBpfObjects(); err != nil {
		log.Fatalf("Failed to load BPF objects: %v", err)
	}
	defer bpfObjects.Close()

	go handleEvents()
	go broadcastEvents()

	go func() {
		time.Sleep(BASELINE_LEARN_DURATION)
		stopLearning()
	}()

	r := gin.Default()

	r.Use(func(c *gin.Context) {
		c.Writer.Header().Set("Access-Control-Allow-Origin", "*")
		c.Writer.Header().Set("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
		c.Writer.Header().Set("Access-Control-Allow-Headers", "Content-Type")
		if c.Request.Method == "OPTIONS" {
			c.AbortWithStatus(204)
			return
		}
		c.Next()
	})

	r.GET("/ws", handleWebSocket)
	r.GET("/api/events", getEvents)
	r.GET("/api/stats", getStats)
	r.GET("/api/policies", getPolicies)
	r.POST("/api/policies", addPolicy)
	r.DELETE("/api/policies/:command", deletePolicy)
	r.POST("/api/policies/:command/enable", enablePolicy)
	r.POST("/api/policies/:command/disable", disablePolicy)
	
	r.GET("/api/baseline/status", getBaselineStatus)
	r.GET("/api/baseline/processes", getBaselineProcesses)
	r.POST("/api/baseline/stop", stopLearningHandler)
	r.POST("/api/baseline/reset", resetLearningHandler)
	r.POST("/api/baseline/block-anomaly", blockAnomalyHandler)

	log.Println("Server starting on :8080...")
	log.Fatal(r.Run(":8080"))
}

func loadBpfObjects() error {
	spec, err := loadBpf()
	if err != nil {
		return err
	}

	bpfObjects = &bpfObjects{}
	if err := spec.LoadAndAssign(bpfObjects, nil); err != nil {
		return err
	}

	tpExecve, err := link.Tracepoint("syscalls", "sys_enter_execve", bpfObjects.TracepointSysEnterExecve, nil)
	if err != nil {
		return err
	}
	defer tpExecve.Close()

	tpPtrace, err := link.Tracepoint("syscalls", "sys_enter_ptrace", bpfObjects.TracepointSysEnterPtrace, nil)
	if err != nil {
		return err
	}
	defer tpPtrace.Close()

	log.Println("BPF programs loaded and attached")
	return nil
}

func handleEvents() {
	rd, err := perf.NewReader(bpfObjects.bpfMaps.Events, PERF_BUFFER_SIZE)
	if err != nil {
		log.Fatalf("Failed to create perf reader: %v", err)
	}
	defer rd.Close()

	log.Println("Perf event reader started, buffer size:", PERF_BUFFER_SIZE)

	for {
		record, err := rd.Read()
		if err != nil {
			if perf.IsClosed(err) {
				return
			}
			log.Printf("Error reading from perf buffer: %v", err)
			continue
		}

		if record.LostSamples != 0 {
			log.Printf("Lost %d samples due to buffer overflow", record.LostSamples)
			continue
		}

		var event Event
		if err := parseEvent(record.RawSample, &event); err != nil {
			log.Printf("Error parsing event: %v", err)
			continue
		}

		event.Time = time.Now().Format(time.RFC3339Nano)
		event.ContainerID = getContainerID(event.PID)
		event.Severity = getSeverity(event)
		
		eventCounter++
		event.ID = eventCounter

		updateStats(event)

		processEventForBaseline(event)

		select {
		case events <- event:
		default:
			log.Printf("Event channel full, dropping event")
		}
	}
}

func parseEvent(data []byte, event *Event) error {
	buf := bytes.NewBuffer(data)

	if err := binary.Read(buf, binary.LittleEndian, &event.PID); err != nil {
		return err
	}
	if err := binary.Read(buf, binary.LittleEndian, &event.PPID); err != nil {
		return err
	}
	if err := binary.Read(buf, binary.LittleEndian, &event.UID); err != nil {
		return err
	}
	if err := binary.Read(buf, binary.LittleEndian, &event.GID); err != nil {
		return err
	}

	commBytes := make([]byte, TASK_COMM_LEN)
	if err := binary.Read(buf, binary.LittleEndian, &commBytes); err != nil {
		return err
	}
	event.Comm = string(bytes.Trim(commBytes, "\x00"))

	if err := binary.Read(buf, binary.LittleEndian, &event.SyscallNr); err != nil {
		return err
	}
	if err := binary.Read(buf, binary.LittleEndian, &event.Timestamp); err != nil {
		return err
	}

	var argc int32
	if err := binary.Read(buf, binary.LittleEndian, &argc); err != nil {
		return err
	}

	event.Argv = make([]string, 0, argc)
	for i := 0; i < int(argc) && i < MAX_ARGS; i++ {
		argBytes := make([]byte, MAX_ARG_LEN)
		if err := binary.Read(buf, binary.LittleEndian, &argBytes); err != nil {
			return err
		}
		event.Argv = append(event.Argv, string(bytes.Trim(argBytes, "\x00")))
	}

	if err := binary.Read(buf, binary.LittleEndian, &event.Blocked); err != nil {
		return err
	}

	return nil
}

func getContainerID(pid uint32) string {
	cgroupPath := fmt.Sprintf("/proc/%d/cgroup", pid)
	data, err := os.ReadFile(cgroupPath)
	if err != nil {
		return ""
	}

	return string(data)
}

func getSeverity(event Event) string {
	if event.SyscallNr == 101 {
		return "critical"
	}
	if event.Blocked {
		return "warning"
	}
	if len(event.Argv) > 0 {
		dangerous := []string{"curl", "wget", "nc", "ncat", "netcat", "bash", "sh"}
		for _, d := range dangerous {
			if event.Argv[0] == d {
				return "high"
			}
		}
	}
	return "info"
}

func updateStats(event Event) {
	statsMu.Lock()
	defer statsMu.Unlock()
	
	currentStats.Total++
	if event.Severity == "critical" {
		currentStats.Critical++
	} else if event.Severity == "high" {
		currentStats.High++
	}
	if event.Blocked {
		currentStats.Blocked++
	}
}

func broadcastEvents() {
	ticker := time.NewTicker(EVENT_BATCH_DELAY)
	defer ticker.Stop()
	
	var batch []Event
	var anomalyBatch []AnomalyEvent
	
	for {
		select {
		case event := <-events:
			batch = append(batch, event)
			if len(batch) >= EVENT_BATCH_SIZE {
				sendBatch(batch)
				batch = nil
			}
		case anomaly := <-anomalyEvents:
			anomalyBatch = append(anomalyBatch, anomaly)
			sendAnomalyBatch(anomalyBatch)
			anomalyBatch = nil
		case <-ticker.C:
			if len(batch) > 0 {
				sendBatch(batch)
				batch = nil
			}
		}
	}
}

func sendAnomalyBatch(batch []AnomalyEvent) {
	data, err := json.Marshal(map[string]interface{}{
		"type":      "anomalies",
		"anomalies": batch,
		"stats":     getCurrentStats(),
	})
	if err != nil {
		log.Printf("Failed to marshal anomaly batch: %v", err)
		return
	}

	clientsMux.RLock()
	defer clientsMux.RUnlock()
	
	for client := range clients {
		select {
		case client.send <- data:
		default:
			log.Printf("Client send buffer full, dropping anomaly message")
		}
	}
}

func sendBatch(batch []Event) {
	data, err := json.Marshal(map[string]interface{}{
		"type":   "batch",
		"events": batch,
		"stats":  getCurrentStats(),
	})
	if err != nil {
		log.Printf("Failed to marshal batch: %v", err)
		return
	}

	clientsMux.RLock()
	defer clientsMux.RUnlock()
	
	for client := range clients {
		select {
		case client.send <- data:
		default:
			log.Printf("Client send buffer full, dropping message")
		}
	}
}

func getCurrentStats() map[string]int64 {
	statsMu.RLock()
	defer statsMu.RUnlock()
	
	return map[string]int64{
		"total":     currentStats.Total,
		"critical":  currentStats.Critical,
		"high":      currentStats.High,
		"blocked":   currentStats.Blocked,
		"anomalies": currentStats.Anomalies,
	}
}

func getBaselineStatus(c *gin.Context) {
	baselineMux.RLock()
	defer baselineMux.RUnlock()
	
	status := map[string]interface{}{
		"is_learning":     baselineStatus.IsLearning,
		"learning_start":  baselineStatus.LearningStart,
		"learning_end":    baselineStatus.LearningEnd,
		"total_processes": baselineStatus.TotalProcesses,
		"learn_duration":  BASELINE_LEARN_DURATION.String(),
	}
	
	c.JSON(200, status)
}

func getBaselineProcesses(c *gin.Context) {
	baselineMux.RLock()
	defer baselineMux.RUnlock()
	
	processes := make([]ProcessBaseline, 0, len(baseline))
	for _, bl := range baseline {
		processes = append(processes, *bl)
	}
	
	c.JSON(200, processes)
}

func stopLearningHandler(c *gin.Context) {
	stopLearning()
	c.JSON(200, gin.H{"status": "stopped", "message": "Baseline learning stopped"})
}

func resetLearningHandler(c *gin.Context) {
	resetBaseline()
	c.JSON(200, gin.H{"status": "reset", "message": "Baseline reset and learning restarted"})
}

func blockAnomalyHandler(c *gin.Context) {
	var req struct {
		Command string `json:"command" binding:"required"`
	}
	
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}
	
	policy := Policy{
		Command:   req.Command,
		Enabled:   true,
		CreatedAt: time.Now().Format(time.RFC3339),
	}
	
	policiesMux.Lock()
	policies[req.Command] = policy
	policiesMux.Unlock()
	
	if err := updateBpfPolicy(req.Command, true); err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}
	
	c.JSON(201, gin.H{"status": "blocked", "command": req.Command})
}

func handleWebSocket(c *gin.Context) {
	conn, err := upgrader.Upgrade(c.Writer, c.Request, nil)
	if err != nil {
		log.Println("WebSocket upgrade error:", err)
		return
	}

	client := &Client{
		conn: conn,
		send: make(chan []byte, 1000),
	}

	clientsMux.Lock()
	clients[client] = true
	clientsMux.Unlock()

	log.Println("New WebSocket client connected")

	go client.writePump()
	go client.readPump()
}

func (c *Client) writePump() {
	defer func() {
		c.conn.Close()
		clientsMux.Lock()
		delete(clients, c)
		clientsMux.Unlock()
		log.Println("WebSocket client disconnected")
	}()

	for message := range c.send {
		if err := c.conn.WriteMessage(websocket.TextMessage, message); err != nil {
			log.Printf("WebSocket write error: %v", err)
			return
		}
	}
}

func (c *Client) readPump() {
	defer func() {
		c.conn.Close()
		close(c.send)
		clientsMux.Lock()
		delete(clients, c)
		clientsMux.Unlock()
	}()

	for {
		_, _, err := c.conn.ReadMessage()
		if err != nil {
			break
		}
	}
}

func getEvents(c *gin.Context) {
	c.JSON(200, gin.H{"status": "ok"})
}

func getStats(c *gin.Context) {
	c.JSON(200, getCurrentStats())
}

func getPolicies(c *gin.Context) {
	policiesMux.RLock()
	defer policiesMux.RUnlock()

	policyList := make([]Policy, 0, len(policies))
	for _, p := range policies {
		policyList = append(policyList, p)
	}
	c.JSON(200, policyList)
}

func addPolicy(c *gin.Context) {
	var req struct {
		Command string `json:"command" binding:"required"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}

	policy := Policy{
		Command:   req.Command,
		Enabled:   true,
		CreatedAt: time.Now().Format(time.RFC3339),
	}

	policiesMux.Lock()
	policies[req.Command] = policy
	policiesMux.Unlock()

	if err := updateBpfPolicy(req.Command, true); err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}

	c.JSON(201, policy)
}

func deletePolicy(c *gin.Context) {
	command := c.Param("command")

	policiesMux.Lock()
	delete(policies, command)
	policiesMux.Unlock()

	if err := updateBpfPolicy(command, false); err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}

	c.JSON(200, gin.H{"status": "deleted"})
}

func enablePolicy(c *gin.Context) {
	command := c.Param("command")

	policiesMux.Lock()
	if p, ok := policies[command]; ok {
		p.Enabled = true
		policies[command] = p
	}
	policiesMux.Unlock()

	if err := updateBpfPolicy(command, true); err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}

	c.JSON(200, gin.H{"status": "enabled"})
}

func disablePolicy(c *gin.Context) {
	command := c.Param("command")

	policiesMux.Lock()
	if p, ok := policies[command]; ok {
		p.Enabled = false
		policies[command] = p
	}
	policiesMux.Unlock()

	if err := updateBpfPolicy(command, false); err != nil {
		c.JSON(500, gin.H{"error": err.Error()})
		return
	}

	c.JSON(200, gin.H{"status": "disabled"})
}

func updateBpfPolicy(command string, block bool) error {
	if bpfObjects == nil {
		return nil
	}

	key := struct {
		Comm [16]byte
	}{}
	copy(key.Comm[:], command)

	if block {
		return bpfObjects.BlockPolicies.Put(key, true)
	}
	return bpfObjects.BlockPolicies.Delete(key)
}

func getProcessName(pid uint32) string {
	processCacheMux.RLock()
	if name, ok := processCache[pid]; ok {
		processCacheMux.RUnlock()
		return name
	}
	processCacheMux.RUnlock()
	
	commPath := fmt.Sprintf("/proc/%d/comm", pid)
	data, err := os.ReadFile(commPath)
	if err != nil {
		return "unknown"
	}
	
	name := strings.TrimSpace(string(data))
	
	processCacheMux.Lock()
	processCache[pid] = name
	processCacheMux.Unlock()
	
	return name
}

func buildProcessChain(pid uint32, maxDepth int) []string {
	var chain []string
	currentPid := pid
	
	for i := 0; i < maxDepth; i++ {
		name := getProcessName(currentPid)
		if name == "unknown" {
			break
		}
		chain = append([]string{name}, chain...)
		
		statusPath := fmt.Sprintf("/proc/%d/status", currentPid)
		data, err := os.ReadFile(statusPath)
		if err != nil {
			break
		}
		
		lines := strings.Split(string(data), "\n")
		var ppid uint32 = 0
		for _, line := range lines {
			if strings.HasPrefix(line, "PPid:") {
				parts := strings.Fields(line)
				if len(parts) >= 2 {
					parsed, err := strconv.ParseUint(parts[1], 10, 32)
					if err == nil {
						ppid = uint32(parsed)
					}
				}
				break
			}
		}
		
		if ppid == 0 || ppid == currentPid {
			break
		}
		currentPid = ppid
	}
	
	return chain
}

func learnBaseline(event Event) {
	baselineMux.Lock()
	defer baselineMux.Unlock()
	
	cmd := event.Comm
	if len(event.Argv) > 0 {
		cmd = event.Argv[0]
	}
	
	if _, exists := baseline[cmd]; !exists {
		baseline[cmd] = &ProcessBaseline{
			Command:       cmd,
			Frequency:     0,
			FirstSeen:     time.Now(),
			LastSeen:      time.Now(),
			ParentProcess: make(map[string]int),
			ChildProcess:  make(map[string]int),
			AvgUID:        make(map[uint32]int),
		}
		baselineStatus.TotalProcesses++
	}
	
	bl := baseline[cmd]
	bl.Frequency++
	bl.LastSeen = time.Now()
	
	parentName := getProcessName(event.PPID)
	bl.ParentProcess[parentName]++
	
	bl.AvgUID[event.UID]++
}

func detectAnomaly(event Event) (bool, float64, string) {
	baselineMux.RLock()
	defer baselineMux.RUnlock()
	
	if baselineStatus.IsLearning {
		return false, 0, ""
	}
	
	cmd := event.Comm
	if len(event.Argv) > 0 {
		cmd = event.Argv[0]
	}
	
	var anomalyScore float64 = 0
	var reasons []string
	var totalChecks int
	
	if bl, exists := baseline[cmd]; exists {
		totalChecks++
		
		parentName := getProcessName(event.PPID)
		if _, parentExists := bl.ParentProcess[parentName]; !parentExists {
			anomalyScore += 0.3
			reasons = append(reasons, "异常父进程")
		}
		
		if _, uidExists := bl.AvgUID[event.UID]; !uidExists {
			anomalyScore += 0.2
			reasons = append(reasons, "异常用户ID")
		}
	} else {
		anomalyScore += 0.5
		reasons = append(reasons, "首次出现进程")
		totalChecks++
	}
	
	dangerousCommands := []string{"curl", "wget", "nc", "netcat", "ncat", "bash", "sh", "zsh", "python", "perl", "ruby"}
	for _, dangerous := range dangerousCommands {
		if strings.Contains(cmd, dangerous) {
			anomalyScore += 0.2
			reasons = append(reasons, "危险命令执行")
			totalChecks++
			break
		}
	}
	
	if event.SyscallNr == 101 {
		anomalyScore += 0.4
		reasons = append(reasons, "ptrace系统调用")
		totalChecks++
	}
	
	if totalChecks > 0 {
		anomalyScore = anomalyScore / float64(totalChecks)
	}
	
	return anomalyScore >= ANOMALY_SCORE_THRESHOLD, anomalyScore, strings.Join(reasons, "; ")
}

func processEventForBaseline(event Event) {
	if baselineStatus.IsLearning {
		learnBaseline(event)
	}
	
	isAnomaly, score, reason := detectAnomaly(event)
	if isAnomaly {
		event.IsAnomaly = true
		event.AnomalyScore = score
		event.AnomalyReason = reason
		event.Severity = "critical"
		
		processChain := buildProcessChain(event.PID, 10)
		
		anomaly := AnomalyEvent{
			Event:        event,
			ProcessChain: processChain,
			RiskLevel:    getRiskLevel(score),
		}
		
		select {
		case anomalyEvents <- anomaly:
		default:
			log.Printf("Anomaly channel full, dropping anomaly event")
		}
		
		statsMu.Lock()
		currentStats.Anomalies++
		statsMu.Unlock()
	}
}

func getRiskLevel(score float64) string {
	switch {
	case score >= 0.9:
		return "critical"
	case score >= 0.7:
		return "high"
	case score >= 0.4:
		return "medium"
	default:
		return "low"
	}
}

func stopLearning() {
	baselineMux.Lock()
	defer baselineMux.Unlock()
	
	if baselineStatus.IsLearning {
		baselineStatus.IsLearning = false
		baselineStatus.LearningEnd = time.Now()
		log.Printf("Baseline learning stopped. Learned %d unique processes", baselineStatus.TotalProcesses)
	}
}

func resetBaseline() {
	baselineMux.Lock()
	defer baselineMux.Unlock()
	
	baseline = make(map[string]*ProcessBaseline)
	baselineStatus.IsLearning = true
	baselineStatus.LearningStart = time.Now()
	baselineStatus.LearningEnd = time.Time{}
	baselineStatus.TotalProcesses = 0
	
	log.Println("Baseline reset and restarted learning")
}

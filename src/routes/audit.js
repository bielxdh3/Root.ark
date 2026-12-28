function registerAuditRoutes(app, context) {
  const {
    auditLog,
    authenticate,
    convertAuditLogsToCSV,
    countBy,
    findSuspiciousIPs,
    getAuditActor,
    getFilteredAuditLogs,
    loadAuditLogs,
    redactAuditLog,
    requireAuditAccess,
  } = context;

  // Date.parse rolls impossible days forward (02-30 becomes 03-02), so compare the day round-trip.
  function isCalendarDay(day) {
    const time = Date.parse(`${day}T00:00:00.000Z`);
    return !Number.isNaN(time) && new Date(time).toISOString().startsWith(day);
  }

  // startDate may carry a time; endDate is a day only, because the filter appends the end-of-day time.
  function rejectInvalidDates(req, res, next) {
    const { startDate, endDate } = req.query;
    const validStart = !startDate || (typeof startDate === "string" && /^\d{4}-\d{2}-\d{2}(T|$)/.test(startDate)
      && isCalendarDay(startDate.slice(0, 10)) && !Number.isNaN(Date.parse(startDate)));
    const validEnd = !endDate || (typeof endDate === "string" && /^\d{4}-\d{2}-\d{2}$/.test(endDate) && isCalendarDay(endDate));
    if (!validStart || !validEnd) return res.status(400).json({ error: "Data invalida" });
    next();
  }

  app.get("/audit/logs", authenticate, requireAuditAccess, rejectInvalidDates, (req, res) => {
    const page = Math.max(1, Number(req.query.page) || 1);
    const limit = Math.min(Math.max(Number(req.query.limit) || 50, 1), 200);
    const logs = getFilteredAuditLogs(req.query, req.user?.username);
    const start = (page - 1) * limit;

    res.json({
      total: logs.length,
      page,
      limit,
      logs: logs.slice(start, start + limit),
    });
  });

  app.get("/audit/summary", authenticate, requireAuditAccess, (req, res) => {
    const logs = loadAuditLogs().logs;
    const critical = logs
      .filter((log) => log.severity === "critical")
      .sort((a, b) => new Date(b.timestamp) - new Date(a.timestamp))
      .slice(0, 10);

    res.json({
      totalLogs: logs.length,
      bySeverity: countBy(logs, "severity"),
      byEventType: countBy(logs, "eventType"),
      byResult: countBy(logs, "result"),
      recentCritical: critical.map((log) => redactAuditLog(log, req.user?.username)),
      failedLogins: logs.filter((log) => log.eventType === "auth.login.failed").length,
      suspiciousIPs: findSuspiciousIPs(logs),
    });
  });

  app.get("/audit/export", authenticate, requireAuditAccess, (_req, res) => {
    res.setHeader("Allow", "POST");
    return res.status(405).json({ error: "Use POST to export audit logs." });
  });

  app.post("/audit/export", authenticate, requireAuditAccess, rejectInvalidDates, (req, res) => {
    const format = String(req.query.format || "json").toLowerCase();
    const logs = getFilteredAuditLogs(req.query, req.user?.username);

    auditLog("audit.exported", getAuditActor(req), { type: "audit", id: "export" }, "exported", "success", {
      format,
      count: logs.length,
    });

    if (format === "csv") {
      res.setHeader("Content-Type", "text/csv; charset=utf-8");
      res.setHeader("Content-Disposition", "attachment; filename=audit-logs.csv");
      return res.send(convertAuditLogsToCSV(logs));
    }

    res.json(logs);
  });
}

module.exports = registerAuditRoutes;

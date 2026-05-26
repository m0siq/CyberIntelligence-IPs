// mongo/init.js
// Inicialización de la base de datos MongoDB para CyberIntelligence IPS

db = db.getSiblingDB('cyberips');

// Colección de alertas detectadas por la IA
db.createCollection('alerts');
db.alerts.createIndex({ src_ip: 1 });
db.alerts.createIndex({ timestamp: -1 });
db.alerts.createIndex({ blocked: 1 });

// Colección de IPs bloqueadas por el módulo de mitigación
db.createCollection('blocked_ips');
db.blocked_ips.createIndex({ ip: 1 }, { unique: true });
db.blocked_ips.createIndex({ blocked_at: -1 });

// Colección de métricas de rendimiento del sistema
db.createCollection('system_metrics');
db.system_metrics.createIndex({ timestamp: -1 });
db.system_metrics.createIndex({ timestamp: 1 }, { expireAfterSeconds: 86400 }); // TTL: 24h

// Insertar documentos de ejemplo para el dashboard
db.blocked_ips.insertMany([
    {
        ip: "0.0.0.0",
        blocked_at: new Date().toISOString(),
        method: "Sistema Iniciado - Ejemplo de registro",
        saved_at: new Date()
    }
]);

print("✅ Base de datos CyberIntelligence IPS inicializada correctamente.");
print("   Colecciones: alerts, blocked_ips, system_metrics");

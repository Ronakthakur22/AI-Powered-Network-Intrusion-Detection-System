#include <iostream>
#include <queue>
#include <stack>
#include <vector>
#include <string>
#include <cctype>
#include <unordered_map>

using namespace std;

// A simple packet for our college demo.
// Real network packets contain binary data; this version stores readable fields.
struct Packet {
    string sourceIP;
    string destinationIP;
    int sourcePort;
    int destinationPort;
    string protocol;
    string payload;
};

// Store packets sent by one source IP.
struct Session {
    int packetCount = 0;
    string combinedPayload;
};

// Check whether the payload contains any known suspicious text.
bool detectThreat(const string& payload) {
    vector<string> signatures = {
        "' OR 1=1",
        "UNION SELECT",
        "<script>",
        "../../etc/passwd",
        "DROP TABLE"
    };

    for (string signature : signatures) {
        // Compare in lowercase so matching is case-insensitive.
        string text = payload;
        for (char& c : text) c = tolower(static_cast<unsigned char>(c));
        for (char& c : signature) c = tolower(static_cast<unsigned char>(c));

        if (text.find(signature) != string::npos) {
            cout << "  [ALERT] Suspicious pattern found: " << signature << '\n';
            return true;
        }
    }

    return false;
}

void analyzePacket(const Packet& packet,
                   unordered_map<string, Session>& sessions,
                   int& alertCount) {
    cout << "\nPacket details\n";
    cout << "  Source      : " << packet.sourceIP << ':' << packet.sourcePort << '\n';
    cout << "  Destination : " << packet.destinationIP << ':' << packet.destinationPort << '\n';
    cout << "  Protocol    : " << packet.protocol << '\n';
    cout << "  Payload     : " << packet.payload << '\n';

    // Demonstrate the protocol layers using a stack.
    stack<string> layers;
    layers.push("Application");
    layers.push(packet.protocol);
    layers.push("IP");
    layers.push("Ethernet");

    cout << "  Layers      : ";
    while (!layers.empty()) {
        cout << layers.top();
        layers.pop();
        if (!layers.empty()) cout << " -> ";
    }
    cout << '\n';

    // Hash map: find or create a session using the source IP as the key.
    Session& session = sessions[packet.sourceIP];
    session.packetCount++;
    session.combinedPayload += packet.payload;

    cout << "  Session packets from " << packet.sourceIP
         << ": " << session.packetCount << '\n';

    if (detectThreat(packet.payload)) {
        alertCount++;
    }
}

int main() {
    // Queue: packets wait here until the program processes them.
    queue<Packet> packetQueue;

    // Predefined packets make this demo work on Windows, macOS, and Linux.
    packetQueue.push({"192.168.1.10", "93.184.216.34", 51000, 80,
                      "TCP", "GET /index.html"});
    packetQueue.push({"192.168.1.20", "10.0.0.5", 52000, 80,
                      "TCP", "GET /login?user=admin' OR 1=1"});
    packetQueue.push({"192.168.1.30", "10.0.0.5", 53000, 8080,
                      "TCP", "Hello from the college project"});
    packetQueue.push({"192.168.1.20", "10.0.0.5", 52000, 80,
                      "TCP", "<script>alert('test')</script>"});
    packetQueue.push({"192.168.1.40", "8.8.8.8", 40000, 53,
                      "UDP", "DNS query: example.com"});

    unordered_map<string, Session> sessions;
    int processedPackets = 0;
    int alertCount = 0;

    cout << "=== Simple Packet Sniffer & Protocol Analyzer ===\n";

    while (!packetQueue.empty()) {
        Packet currentPacket = packetQueue.front();
        packetQueue.pop();

        analyzePacket(currentPacket, sessions, alertCount);
        processedPackets++;
    }

    cout << "\n=== Summary ===\n";
    cout << "Packets processed : " << processedPackets << '\n';
    cout << "Suspicious alerts : " << alertCount << '\n';
    cout << "Sessions tracked  : " << sessions.size() << '\n';

    cout << "\nSession summary:\n";
    for (const auto& item : sessions) {
        cout << "  " << item.first
             << " | packets: " << item.second.packetCount
             << " | combined payload: " << item.second.combinedPayload << '\n';
    }

    return 0;
}

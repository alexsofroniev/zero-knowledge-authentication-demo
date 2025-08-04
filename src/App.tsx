import React, { useState, useCallback, useEffect } from "react";
import "./App.css";

// Simulate different devices/browsers
const DEVICE_TYPES = [
  { id: "device1", name: "Desktop Chrome", icon: "💻" },
  { id: "device2", name: "Mobile Chrome", icon: "📱" },
];

// Zero-Knowledge Authentication Class
class ZeroKnowledgeAuth {
  constructor() {
    this.authIterations = 100000; // For authentication hash
    this.encryptionIterations = 100000; // For data encryption
    this.algorithm = "AES-GCM";
    this.ivLength = 12;
  }

  // Create deterministic salt from email for authentication
  async createAuthSalt(email) {
    const encoder = new TextEncoder();
    const normalizedEmail = email.toLowerCase().trim();
    const hash = await crypto.subtle.digest(
      "SHA-256",
      encoder.encode(normalizedEmail)
    );
    return new Uint8Array(hash.slice(0, 16)); // 16 bytes salt
  }

  // Create email hash for database indexing (never store plaintext emails)
  async createEmailHash(email) {
    const encoder = new TextEncoder();
    const normalizedEmail = email.toLowerCase().trim();
    const hash = await crypto.subtle.digest(
      "SHA-256",
      encoder.encode("email_index:" + normalizedEmail)
    );
    return Array.from(new Uint8Array(hash))
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("");
  }

  // Encrypt email for storage
  async encryptEmail(email, encryptionKey) {
    const encoder = new TextEncoder();
    const iv = crypto.getRandomValues(new Uint8Array(this.ivLength));

    const encrypted = await crypto.subtle.encrypt(
      {
        name: "AES-GCM",
        iv: iv,
      },
      encryptionKey,
      encoder.encode(email.toLowerCase().trim())
    );

    // Combine IV and encrypted email
    const combined = new Uint8Array(iv.length + encrypted.byteLength);
    combined.set(iv);
    combined.set(new Uint8Array(encrypted), iv.length);

    return combined;
  }

  // Decrypt email
  async decryptEmail(encryptedEmail, encryptionKey) {
    try {
      const iv = encryptedEmail.slice(0, this.ivLength);
      const data = encryptedEmail.slice(this.ivLength);

      const decrypted = await crypto.subtle.decrypt(
        {
          name: "AES-GCM",
          iv: iv,
        },
        encryptionKey,
        data
      );

      const decoder = new TextDecoder();
      return decoder.decode(decrypted);
    } catch (error) {
      throw new Error("Email decryption failed");
    }
  }

  // Encrypt metadata (timestamps, etc.)
  async encryptMetadata(metadata, encryptionKey) {
    const encoder = new TextEncoder();
    const iv = crypto.getRandomValues(new Uint8Array(this.ivLength));

    const encrypted = await crypto.subtle.encrypt(
      {
        name: "AES-GCM",
        iv: iv,
      },
      encryptionKey,
      encoder.encode(JSON.stringify(metadata))
    );

    // Combine IV and encrypted metadata
    const combined = new Uint8Array(iv.length + encrypted.byteLength);
    combined.set(iv);
    combined.set(new Uint8Array(encrypted), iv.length);

    return combined;
  }

  // Decrypt metadata
  async decryptMetadata(encryptedMetadata, encryptionKey) {
    try {
      const iv = encryptedMetadata.slice(0, this.ivLength);
      const data = encryptedMetadata.slice(this.ivLength);

      const decrypted = await crypto.subtle.decrypt(
        {
          name: "AES-GCM",
          iv: iv,
        },
        encryptionKey,
        data
      );

      const decoder = new TextDecoder();
      return JSON.parse(decoder.decode(decrypted));
    } catch (error) {
      throw new Error("Metadata decryption failed");
    }
  }

  // Create authentication hash (stored in database)
  async createAuthHash(password, email) {
    const authSalt = await this.createAuthSalt(email);
    const encoder = new TextEncoder();

    const keyMaterial = await crypto.subtle.importKey(
      "raw",
      encoder.encode(password),
      { name: "PBKDF2" },
      false,
      ["deriveBits"]
    );

    const hashBits = await crypto.subtle.deriveBits(
      {
        name: "PBKDF2",
        salt: authSalt,
        iterations: this.authIterations,
        hash: "SHA-256",
      },
      keyMaterial,
      256
    );

    return Array.from(new Uint8Array(hashBits));
  }

  // Derive encryption key for user data (separate from auth)
  async deriveEncryptionKey(password, email) {
    const encoder = new TextEncoder();
    const keyMaterial = await crypto.subtle.importKey(
      "raw",
      encoder.encode(password),
      { name: "PBKDF2" },
      false,
      ["deriveKey"]
    );

    // Use email as additional entropy for encryption key
    const encryptionSalt = await crypto.subtle.digest(
      "SHA-256",
      encoder.encode(email + ":encryption")
    );

    return crypto.subtle.deriveKey(
      {
        name: "PBKDF2",
        salt: new Uint8Array(encryptionSalt.slice(0, 16)),
        iterations: this.encryptionIterations,
        hash: "SHA-256",
      },
      keyMaterial,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"]
    );
  }

  // Encrypt user data
  async encryptUserData(data, encryptionKey) {
    const encoder = new TextEncoder();
    const iv = crypto.getRandomValues(new Uint8Array(this.ivLength));

    const encrypted = await crypto.subtle.encrypt(
      {
        name: "AES-GCM",
        iv: iv,
      },
      encryptionKey,
      encoder.encode(JSON.stringify(data))
    );

    // Combine IV and encrypted data
    const combined = new Uint8Array(iv.length + encrypted.byteLength);
    combined.set(iv);
    combined.set(new Uint8Array(encrypted), iv.length);

    return combined;
  }

  // Decrypt user data
  async decryptUserData(encryptedData, encryptionKey) {
    try {
      const iv = encryptedData.slice(0, this.ivLength);
      const data = encryptedData.slice(this.ivLength);

      const decrypted = await crypto.subtle.decrypt(
        {
          name: "AES-GCM",
          iv: iv,
        },
        encryptionKey,
        data
      );

      const decoder = new TextDecoder();
      return JSON.parse(decoder.decode(decrypted));
    } catch (error) {
      throw new Error("Decryption failed: Invalid password or corrupted data");
    }
  }

  // Utility: Convert buffer to base64 for storage
  bufferToBase64(buffer) {
    return btoa(String.fromCharCode(...new Uint8Array(buffer)));
  }

  // Utility: Convert base64 back to buffer
  base64ToBuffer(base64) {
    const binary = atob(base64);
    const buffer = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      buffer[i] = binary.charCodeAt(i);
    }
    return buffer;
  }
}

// Simulated Database (localStorage for demo)
class SimulatedDatabase {
  constructor() {
    this.users = JSON.parse(localStorage.getItem("zk_users") || "{}");
    this.userData = JSON.parse(localStorage.getItem("zk_user_data") || "{}");
  }

  // Save user authentication data
  async saveUser(
    emailHash,
    authHash,
    encryptedEmail,
    encryptedProfile,
    encryptedMetadata
  ) {
    this.users[emailHash] = {
      authHash,
      encryptedEmail,
      encryptedProfile,
      encryptedMetadata,
    };
    localStorage.setItem("zk_users", JSON.stringify(this.users));
  }

  // Verify user credentials
  async verifyUser(emailHash, authHash) {
    const user = this.users[emailHash];
    if (!user) return null;

    // Compare auth hashes
    const storedHash = user.authHash;
    if (storedHash.length !== authHash.length) return null;

    for (let i = 0; i < storedHash.length; i++) {
      if (storedHash[i] !== authHash[i]) return null;
    }

    return user;
  }

  // Update last login timestamp (encrypted)
  async updateLastLogin(emailHash, encryptedMetadata) {
    if (this.users[emailHash]) {
      this.users[emailHash].encryptedMetadata = encryptedMetadata;
      localStorage.setItem("zk_users", JSON.stringify(this.users));
    }
  }

  // Save encrypted user data
  async saveUserData(emailHash, encryptedData) {
    this.userData[emailHash] = encryptedData;
    localStorage.setItem("zk_user_data", JSON.stringify(this.userData));
  }

  // Get encrypted user data
  async getUserData(emailHash) {
    return this.userData[emailHash] || null;
  }

  // Get all users (for demo purposes - shows only hashes)
  getAllUsers() {
    return Object.keys(this.users).map((emailHash) => ({
      emailHash: emailHash.substring(0, 16) + "...",
      encryptedEmail: this.users[emailHash].encryptedEmail
        ? this.users[emailHash].encryptedEmail.substring(0, 32) + "..."
        : "No encrypted email",
      authHashPreview: this.users[emailHash].authHash
        .slice(0, 8)
        .map((b) => b.toString(16).padStart(2, "0"))
        .join(""),
      encryptedDataPreview: this.userData[emailHash]
        ? this.userData[emailHash].substring(0, 64) + "..."
        : "No data",
      encryptedMetadata: this.users[emailHash].encryptedMetadata
        ? this.users[emailHash].encryptedMetadata.substring(0, 32) + "..."
        : "No metadata",
    }));
  }
}

// Password Strength Component
function PasswordStrength({ password }) {
  const calculateStrength = (pwd) => {
    if (!pwd) return { score: 0, level: "none" };

    let score = 0;
    if (pwd.length >= 12) score += 25;
    if (/[A-Z]/.test(pwd)) score += 20;
    if (/[a-z]/.test(pwd)) score += 20;
    if (/\d/.test(pwd)) score += 15;
    if (/[!@#$%^&*]/.test(pwd)) score += 20;

    let level = "weak";
    if (score >= 80) level = "strong";
    else if (score >= 60) level = "good";
    else if (score >= 40) level = "fair";

    return { score, level };
  };

  const strength = calculateStrength(password);
  const colors = {
    none: "#e0e0e0",
    weak: "#ff4444",
    fair: "#ffbb33",
    good: "#00C851",
    strong: "#007E33",
  };

  return (
    <div className="password-strength">
      <div className="strength-bar">
        <div
          className="strength-fill"
          style={{
            width: `${strength.score}%`,
            backgroundColor: colors[strength.level],
          }}
        />
      </div>
      <span className="strength-text" style={{ color: colors[strength.level] }}>
        {strength.level.charAt(0).toUpperCase() + strength.level.slice(1)}
      </span>
    </div>
  );
}

// Device Selector Component
function DeviceSelector({ devices, currentDevice, onDeviceChange }) {
  return (
    <div className="device-selector">
      <h4>Select Device:</h4>
      <div className="device-buttons vertical">
        {devices.map((device) => (
          <button
            key={device.id}
            className={`device-btn ${
              currentDevice === device.id ? "active" : ""
            }`}
            onClick={() => onDeviceChange(device.id)}
          >
            <span className="device-icon">{device.icon}</span>
            <span className="device-name">{device.name}</span>
          </button>
        ))}
      </div>
    </div>
  );
}

// User Profile Component
function UserProfile({ profile, metadata, onUpdate }) {
  const [editing, setEditing] = useState(false);
  const [editData, setEditData] = useState(profile);

  const handleSave = () => {
    onUpdate(editData);
    setEditing(false);
  };

  if (!profile) return <div className="no-profile">No profile data</div>;

  return (
    <div className="user-profile">
      <h3>🔓 Decrypted User Profile</h3>
      {editing ? (
        <div className="profile-edit">
          <input
            type="text"
            value={editData.name}
            onChange={(e) => setEditData({ ...editData, name: e.target.value })}
            placeholder="Full Name"
          />
          <input
            type="text"
            value={editData.location}
            onChange={(e) =>
              setEditData({ ...editData, location: e.target.value })
            }
            placeholder="Location"
          />
          <textarea
            value={editData.notes}
            onChange={(e) =>
              setEditData({ ...editData, notes: e.target.value })
            }
            placeholder="Private Notes"
            rows="3"
          />
          <div className="edit-buttons">
            <button className="btn-save" onClick={handleSave}>
              Save
            </button>
            <button className="btn-cancel" onClick={() => setEditing(false)}>
              Cancel
            </button>
          </div>
        </div>
      ) : (
        <div className="profile-view">
          <div className="profile-field">
            <label>Name:</label>
            <span>{profile.name}</span>
          </div>
          <div className="profile-field">
            <label>Location:</label>
            <span>{profile.location}</span>
          </div>
          <div className="profile-field">
            <label>Notes:</label>
            <span>{profile.notes}</span>
          </div>
          <div className="profile-field">
            <label>Last Login:</label>
            <span>
              {metadata ? new Date(metadata.lastLogin).toLocaleString() : "N/A"}
            </span>
          </div>
          <button className="btn-edit" onClick={() => setEditing(true)}>
            Edit Profile
          </button>
        </div>
      )}
    </div>
  );
}

// Main Auth Demo Component
function App() {
  const [currentDevice, setCurrentDevice] = useState("device1");
  const [mode, setMode] = useState("login"); // 'login' or 'register'
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [isLoggedIn, setIsLoggedIn] = useState(false);
  const [userProfile, setUserProfile] = useState(null);
  const [userMetadata, setUserMetadata] = useState(null);
  const [isProcessing, setIsProcessing] = useState(false);
  const [error, setError] = useState("");
  const [deviceSessions, setDeviceSessions] = useState({});

  const auth = new ZeroKnowledgeAuth();
  const db = new SimulatedDatabase();

  // Initialize with demo data
  useEffect(() => {
    const initDemoData = async () => {
      // Check if demo user exists
      const demoEmail = "demo@example.com";
      const demoPassword = "SecurePass123!";

      try {
        const emailHash = await auth.createEmailHash(demoEmail);
        const authHash = await auth.createAuthHash(demoPassword, demoEmail);
        const existingUser = await db.verifyUser(emailHash, authHash);

        if (!existingUser) {
          // Create demo user
          const encryptionKey = await auth.deriveEncryptionKey(
            demoPassword,
            demoEmail
          );

          // Encrypt email
          const encryptedEmail = await auth.encryptEmail(
            demoEmail,
            encryptionKey
          );
          const base64Email = auth.bufferToBase64(encryptedEmail);

          // Encrypt metadata (timestamps)
          const metadata = {
            createdAt: Date.now(),
            lastLogin: Date.now(),
          };
          const encryptedMetadata = await auth.encryptMetadata(
            metadata,
            encryptionKey
          );
          const base64Metadata = auth.bufferToBase64(encryptedMetadata);

          const demoProfile = {
            name: "Demo User",
            location: "San Francisco, CA",
            notes:
              "This is a demo account showing zero-knowledge authentication",
          };

          const encryptedProfile = await auth.encryptUserData(
            demoProfile,
            encryptionKey
          );
          const base64Profile = auth.bufferToBase64(encryptedProfile);

          await db.saveUser(
            emailHash,
            authHash,
            base64Email,
            base64Profile,
            base64Metadata
          );
          await db.saveUserData(emailHash, base64Profile);
        }
      } catch (err) {
        console.log("Demo data already exists");
      }
    };

    initDemoData();
  }, []);

  const handleRegister = async () => {
    if (!email || !password) {
      setError("Please enter both email and password");
      return;
    }

    setIsProcessing(true);
    setError("");

    try {
      // Create email hash for database indexing
      const emailHash = await auth.createEmailHash(email);

      // Create authentication hash
      const authHash = await auth.createAuthHash(password, email);

      // Create encryption key
      const encryptionKey = await auth.deriveEncryptionKey(password, email);

      // Encrypt email
      const encryptedEmail = await auth.encryptEmail(email, encryptionKey);
      const base64Email = auth.bufferToBase64(encryptedEmail);

      // Encrypt metadata (timestamps)
      const metadata = {
        createdAt: Date.now(),
        lastLogin: Date.now(),
      };
      const encryptedMetadata = await auth.encryptMetadata(
        metadata,
        encryptionKey
      );
      const base64Metadata = auth.bufferToBase64(encryptedMetadata);

      // Create initial user profile
      const initialProfile = {
        name: "",
        location: "",
        notes: "",
      };

      // Encrypt profile
      const encryptedProfile = await auth.encryptUserData(
        initialProfile,
        encryptionKey
      );
      const base64Profile = auth.bufferToBase64(encryptedProfile);

      // Save to database using email hash
      await db.saveUser(
        emailHash,
        authHash,
        base64Email,
        base64Profile,
        base64Metadata
      );
      await db.saveUserData(emailHash, base64Profile);

      // Auto-login after registration
      setUserProfile(initialProfile);
      setUserMetadata(metadata);
      setIsLoggedIn(true);
      setDeviceSessions({
        ...deviceSessions,
        [currentDevice]: { email, loginTime: Date.now() },
      });
    } catch (err) {
      setError("Registration failed: " + err.message);
    } finally {
      setIsProcessing(false);
    }
  };

  const handleLogin = async () => {
    if (!email || !password) {
      setError("Please enter both email and password");
      return;
    }

    setIsProcessing(true);
    setError("");

    try {
      // Create email hash for database lookup
      const emailHash = await auth.createEmailHash(email);

      // Create authentication hash from entered password
      const authHash = await auth.createAuthHash(password, email);

      // Verify with database using email hash
      const user = await db.verifyUser(emailHash, authHash);
      if (!user) {
        throw new Error("Invalid email or password");
      }

      // Derive encryption key
      const encryptionKey = await auth.deriveEncryptionKey(password, email);

      // Update last login timestamp (encrypted)
      const currentMetadata = user.encryptedMetadata
        ? await auth.decryptMetadata(
            auth.base64ToBuffer(user.encryptedMetadata),
            encryptionKey
          )
        : { createdAt: Date.now() };

      const updatedMetadata = {
        ...currentMetadata,
        lastLogin: Date.now(),
      };
      const encryptedMetadata = await auth.encryptMetadata(
        updatedMetadata,
        encryptionKey
      );
      const base64Metadata = auth.bufferToBase64(encryptedMetadata);
      await db.updateLastLogin(emailHash, base64Metadata);

      // Store decrypted metadata for UI display
      setUserMetadata(updatedMetadata);

      // Get and decrypt user data
      const encryptedData = await db.getUserData(emailHash);
      if (encryptedData) {
        const encryptedBuffer = auth.base64ToBuffer(encryptedData);
        const decryptedProfile = await auth.decryptUserData(
          encryptedBuffer,
          encryptionKey
        );
        setUserProfile(decryptedProfile);
      }

      setIsLoggedIn(true);
      setDeviceSessions({
        ...deviceSessions,
        [currentDevice]: { email, loginTime: Date.now() },
      });
    } catch (err) {
      setError("Login failed: " + err.message);
    } finally {
      setIsProcessing(false);
    }
  };

  const handleLogout = () => {
    setIsLoggedIn(false);
    setUserProfile(null);
    setUserMetadata(null);
    setEmail("");
    setPassword("");
    setError("");

    const newSessions = { ...deviceSessions };
    delete newSessions[currentDevice];
    setDeviceSessions(newSessions);
  };

  const handleProfileUpdate = async (updatedProfile) => {
    if (!isLoggedIn || !email || !password) return;

    try {
      const updatedData = {
        ...updatedProfile,
        lastUpdated: Date.now(),
      };

      // Create email hash for database lookup
      const emailHash = await auth.createEmailHash(email);

      // Re-derive encryption key
      const encryptionKey = await auth.deriveEncryptionKey(password, email);

      // Encrypt updated profile
      const encryptedProfile = await auth.encryptUserData(
        updatedData,
        encryptionKey
      );
      const base64Profile = auth.bufferToBase64(encryptedProfile);

      // Save to database using email hash
      await db.saveUserData(emailHash, base64Profile);

      setUserProfile(updatedData);
    } catch (err) {
      setError("Failed to update profile: " + err.message);
    }
  };

  const handleDeviceChange = (deviceId) => {
    // Simulate switching devices
    setCurrentDevice(deviceId);

    // Check if logged in on this device
    const session = deviceSessions[deviceId];
    if (session) {
      setEmail(session.email);
      setIsLoggedIn(true);
      // Note: In real app, would need to re-enter password to decrypt data
    } else {
      setIsLoggedIn(false);
      setUserProfile(null);
      setUserMetadata(null);
      setEmail("");
      setPassword("");
    }
  };

  const currentDeviceInfo = DEVICE_TYPES.find((d) => d.id === currentDevice);
  const allUsers = db.getAllUsers();

  return (
    <div className="auth-demo">
      <header className="demo-header">
        <h1>🔐 Zero-Knowledge Authentication Demo</h1>
        <p>
          Multi-device military-grade authentication without unencrypted data
          storage
        </p>
      </header>

      <div className="demo-container">
        <div className="main-layout">
          <div className="left-panel">
            <DeviceSelector
              devices={DEVICE_TYPES}
              currentDevice={currentDevice}
              onDeviceChange={handleDeviceChange}
            />

            <div className="current-device">
              <h3>
                {currentDeviceInfo.icon} {currentDeviceInfo.name}
                {deviceSessions[currentDevice] && (
                  <span className="session-indicator">
                    🟢 Authenticated as {deviceSessions[currentDevice].email}
                  </span>
                )}
              </h3>
            </div>
          </div>

          <div className="right-panel">
            <div className="content-section">
              {!isLoggedIn ? (
                <div className="auth-form">
                  <div className="mode-selector">
                    <button
                      className={mode === "login" ? "active" : ""}
                      onClick={() => setMode("login")}
                    >
                      Login
                    </button>
                    <button
                      className={mode === "register" ? "active" : ""}
                      onClick={() => setMode("register")}
                    >
                      Register
                    </button>
                  </div>

                  <div className="form-group">
                    <label>Email:</label>
                    <input
                      type="email"
                      value={email}
                      onChange={(e) => setEmail(e.target.value)}
                      placeholder="Enter your email"
                    />
                  </div>

                  <div className="form-group">
                    <label>Password:</label>
                    <input
                      type="password"
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      placeholder="Enter your password"
                    />
                    {mode === "register" && (
                      <PasswordStrength password={password} />
                    )}
                  </div>

                  {mode === "login" && (
                    <div className="demo-hint">
                      <strong>Try demo account:</strong>
                      <br />
                      Email: demo@example.com
                      <br />
                      Password: SecurePass123!
                    </div>
                  )}

                  <button
                    className="auth-button"
                    onClick={mode === "login" ? handleLogin : handleRegister}
                    disabled={isProcessing}
                  >
                    {isProcessing
                      ? "Processing..."
                      : mode === "login"
                      ? "Login"
                      : "Create Account"}
                  </button>

                  {error && <div className="error-message">⚠️ {error}</div>}
                </div>
              ) : (
                <div className="user-dashboard">
                  <div className="dashboard-header">
                    <h3>Welcome back!</h3>
                    <button className="logout-btn" onClick={handleLogout}>
                      Logout from {currentDeviceInfo.name}
                    </button>
                  </div>

                  <UserProfile
                    profile={userProfile}
                    metadata={userMetadata}
                    onUpdate={handleProfileUpdate}
                  />
                </div>
              )}
            </div>

            <div className="database-section">
              <div className="database-view">
                <h3>🗄️ Database Contents (Server View)</h3>
                <p>
                  This shows what the server actually stores - notice no
                  passwords, emails, timestamps, or readable data!
                </p>

                {allUsers.length > 0 ? (
                  <div className="user-list">
                    {allUsers.map((user, index) => (
                      <div key={index} className="db-user">
                        <div>
                          <strong>Email Hash:</strong> {user.emailHash}
                        </div>
                        <div>
                          <strong>Encrypted Email:</strong>{" "}
                          {user.encryptedEmail}
                        </div>
                        <div>
                          <strong>Auth Hash:</strong> {user.authHashPreview}...
                          (truncated)
                        </div>
                        <div>
                          <strong>Encrypted Data:</strong>{" "}
                          {user.encryptedDataPreview}
                        </div>
                        <div>
                          <strong>Encrypted Metadata:</strong>{" "}
                          {user.encryptedMetadata}
                        </div>
                      </div>
                    ))}
                  </div>
                ) : (
                  <div className="no-users">No users registered yet</div>
                )}
              </div>
            </div>
          </div>
        </div>
        <div className="device-sessions">
          <h4>Active Sessions:</h4>
          {Object.entries(deviceSessions).map(([deviceId, session]) => {
            const device = DEVICE_TYPES.find((d) => d.id === deviceId);
            return (
              <div key={deviceId} className="session-item">
                <span>
                  {device.icon} {device.name}
                </span>
                <span>
                  Logged in: {new Date(session.loginTime).toLocaleTimeString()}
                </span>
              </div>
            );
          })}
        </div>

        <div className="info-section">
          <h3>🧠 How Zero-Knowledge Auth Works</h3>
          <ul>
            <li>
              <strong>Email Privacy:</strong> Emails are hashed for indexing +
              encrypted for storage
            </li>
            <li>
              <strong>Metadata Privacy:</strong> Timestamps and activity data
              are encrypted
            </li>
            <li>
              <strong>Registration:</strong> Client creates auth hash +
              encryption key from password
            </li>
            <li>
              <strong>Storage:</strong> Only encrypted hashes stored on server
              (no plaintext data)
            </li>
            <li>
              <strong>Login:</strong> Client recreates hash from password for
              verification
            </li>
            <li>
              <strong>Data Access:</strong> Same password derives same
              encryption key on any device
            </li>
            <li>
              <strong>Multi-Device:</strong> Works everywhere because password
              IS the key
            </li>
          </ul>
          <button
            onClick={() => {
              localStorage.clear();
              window.location.reload();
            }}
            style={{
              padding: "8px 16px",
              background: "#dc3545",
              color: "white",
              border: "none",
              borderRadius: "6px",
              cursor: "pointer",
              marginTop: "15px",
              fontSize: "0.9rem",
            }}
          >
            🗑️ Clear Demo Data
          </button>
        </div>
      </div>
    </div>
  );
}

export default App;

const express = require("express");
const { open } = require("sqlite");
const sqlite3 = require("sqlite3");
const path = require("path");
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");

const server = express();
server.use(express.json());

let db = null;
const dbPath = path.join(__dirname, "covid19IndiaPortal.db");
const PORT = 3000;

const initializeDBandServer = async () => {
  try {
    db = await open({
      filename: dbPath,
      driver: sqlite3.Database,
    });

    const userTable = `
        CREATE TABLE IF NOT EXISTS user (
        user_id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password TEXT NOT NULL
        );
    `;
    await db.exec(userTable);

    const stateTable = `
        CREATE TABLE IF NOT EXISTS state (
        state_id INTEGER PRIMARY KEY AUTOINCREMENT,
        state_name TEXT NOT NULL,
        population INTEGER NOT NULL
        );
    `;
    await db.exec(stateTable);

    const districtTable = `
        CREATE TABLE IF NOT EXISTS district (
        district_id INTEGER PRIMARY KEY AUTOINCREMENT,
        district_name TEXT NOT NULL,
        state_id INTEGER,
        cases INTEGER,
        cured INTEGER,
        active INTEGER,
        deaths INTEGER,
        FOREIGN KEY (state_id) REFERENCES state(state_id)
        );
    `;
    await db.exec(districtTable);

    server.listen(PORT, () => {
      console.log(`Server Running at http://localhost:${PORT}/`);
    });
  } catch (error) {
    console.log(`DB Error: ${error.message}`);
    process.exit(1);
  }
};
initializeDBandServer();

const caseConversion = (obj) => {
  const newObj = {};
  const toCamelCase = (str) =>
    str.replace(/_([a-z])/g, (_, letter) => letter.toUpperCase());

  for (let key in obj) {
    newObj[toCamelCase(key)] = obj[key];
  }
  return newObj;
};

const authenticateToken = (request, response, next) => {
  const autheHeader = request.headers["authorization"];
  if (autheHeader === undefined) {
    response.status(401);
    response.send("Invalid JWT Token");
  } else {
    const jwtToken = autheHeader.split(" ")[1];
    jwt.verify(jwtToken, "MY_SECRET_TOKEN", (error, payload) => {
      if (error) {
        response.status(401);
        response.send("Invalid JWT Token");
      } else {
        next();
      }
    });
  }
};

// API 1

server.post("/user-signup/", async (request, response) => {
  const { username, password } = request.body;

  const dbUserQuery = `SELECT * FROM user WHERE username = ?;`;
  const dbUser = await db.get(dbUserQuery, [username]);

  if (dbUser !== undefined) {
    response.status(400);
    response.send("User Already Exist");
  } else {
    const addUserQuery = `
    INSERT INTO user (username, password)
    VALUES (?, ?);
  `;

    const saltRounds = 12;
    const hashedPassword = await bcrypt.hash(password, saltRounds);
    await db.run(addUserQuery, [username, hashedPassword]);
    response.send("User Successfully Added");
  }
});

// API 2

server.post("/login/", async (request, response) => {
  const { username, password } = request.body;
  const dbUserQuery = `SELECT * FROM user WHERE username = ?;`;
  const dbUser = await db.get(dbUserQuery, [username]);

  if (dbUser === undefined) {
    response.status(400);
    response.send("Invalid user");
  } else {
    const passwordMatched = await bcrypt.compare(password, dbUser.password);
    if (!passwordMatched) {
      response.status(400);
      response.send("Invalid password");
    } else {
      const payload = { username };
      const jwtToken = jwt.sign(payload, "MY_SECRET_TOKEN");
      response.send({ jwtToken });
    }
  }
});

// API 3

server.post("/state-add/", authenticateToken, async (request, response) => {
  const { stateName, population } = request.body;

  const addStateQuery = `
    INSERT INTO state (state_name, population) 
    VALUES (?, ?);
  `;
  await db.run(addStateQuery, [stateName, population]);
  response.send("State Successfully Added");
});

// API 4

server.post("/district-add/", authenticateToken, async (request, response) => {
  const { districtName, stateId, cases, cured, active, deaths } = request.body;

  const addDistrictQuery = `
    INSERT INTO district (district_name, state_id, cases, cured, active, deaths) 
    VALUES (?, ?, ?, ?, ?, ?);
  `;
  await db.run(addDistrictQuery, [
    districtName,
    stateId,
    cases,
    cured,
    active,
    deaths,
  ]);
  response.send("District Successfully Added");
});

// API 5

server.get("/states/", authenticateToken, async (request, response) => {
  const getStatesQuery = `SELECT * FROM state;`;
  const result = await db.all(getStatesQuery);
  const states = result.map((eachItem) => caseConversion(eachItem));
  response.send(states);
});

// API 6

server.get("/districts/", authenticateToken, async (request, response) => {
  const getDistrictsQuery = `SELECT * FROM district;`;
  const result = await db.all(getDistrictsQuery);
  const districts = result.map((eachItem) => caseConversion(eachItem));
  response.send(districts);
});

// API 7

server.get(
  "/states/:stateId/",
  authenticateToken,
  async (request, response) => {
    const { stateId } = request.params;

    const getStatesQuery = `SELECT * FROM state WHERE state_id = ?;`;
    const result = await db.get(getStatesQuery, [stateId]);
    response.send(caseConversion(result));
  }
);

// API 8

server.get(
  "/districts/:districtId/",
  authenticateToken,
  async (request, response) => {
    const { districtId } = request.params;

    const getDistrictQuery = `SELECT * FROM district WHERE district_id = ? ;`;
    const district = await db.get(getDistrictQuery, [districtId]);
    response.send(caseConversion(district));
  }
);

// API 9

server.delete(
  "/districts/:districtId/",
  authenticateToken,
  async (request, response) => {
    const { districtId } = request.params;

    const deleteDistrictQuery = `DELETE FROM district WHERE district_id = ?;`;
    await db.run(deleteDistrictQuery, [districtId]);
    response.send("District Removed");
  }
);

// API 10

server.put(
  "/districts/:districtId/",
  authenticateToken,
  async (request, response) => {
    const { districtId } = request.params;
    const { districtName, stateId, cases, cured, active, deaths } =
      request.body;

    const updateDistrictQuery = `
    UPDATE 
      district
    SET 
      district_name = ?, 
      state_id = ?, 
      cases = ?, 
      cured = ?, 
      active = ?, 
      deaths = ?
    WHERE 
      district_id = ?;
  `;
    await db.run(updateDistrictQuery, [
      districtName,
      stateId,
      cases,
      cured,
      active,
      deaths,
      districtId,
    ]);
    response.send("District Details Updated");
  }
);

// API 11

server.get(
  "/states/:stateId/stats/",
  authenticateToken,
  async (request, response) => {
    const { stateId } = request.params;

    const getStatisticsQuery = `
    SELECT 
      SUM(cases) as totalCases,
      SUM(cured) as totalCured,
      SUM(active) as totalActive,
      SUM(deaths) as totalDeaths
    FROM district
    WHERE state_id = ?;
  `;
    const stateStatistics = await db.get(getStatisticsQuery, [stateId]);
    response.send(caseConversion(stateStatistics));
  }
);

module.exports = server;

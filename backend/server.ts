//imports

import express, { response, type Express } from "express";
import mongoose from "mongoose";
import cors from "cors";
import jwt from "jsonwebtoken";
import bcrypt from "bcrypt";
import "dotenv/config";
import User from "./models/user";

//main variables
const server: Express = express();
const port: number = 3000;
const { MONGO_URI, JWT_SECRET } = process.env;

//middleware
server.use(express.urlencoded({ extended: true }));
server.use(express.json());
server.use(cors());

//if either are not found in .env  throw error
if (!MONGO_URI || !JWT_SECRET) {
  throw new Error("Mongo URI or JWT secret is not found in .env");
}

//conect to db and start

mongoose
  .connect(MONGO_URI)
  .then(() =>
    server.listen(port, () =>
      console.log(`Connected to DB\n Server is listening on ${port} `),
    ),
  )
  .catch((error) => console.log(error));

//routes
//root route will direct /users
server.get("/", (request, response) => {
  response.redirect("/users");
});

//get users route
server.get("/users", async (request, response) => {
  try {
    const users = await User.find();
    response.status(200).send(users);
  } catch (error) {
    console.log(error);
    response.status(500).send(error);
  }
});

//post register route to create new users
server.post("/register", async (request, response) => {
  const { username, password } = request.body;
  console.log(request.body);
  try {
    const hashedPassword = await bcrypt.hash(password, 10);
    const newUser = new User({ username, password: hashedPassword });
    await newUser.save();
    response.status(200).send({ message: `User ${username} is created` });
  } catch (error) {
    if (
      error instanceof mongoose.mongo.MongoServerError &&
      error.code === 11000
    ) {
      return response.status(409).send({ message: "username already exists" });
    }
  }
});

//post login route to authenticate users by finding their username that comparing their has password with password they log in

server.post("/login", async (request, response) => {
  const { username, password } = request.body;
  try {
    const loginUser = await User.findOne({ username });
    if (!loginUser) {
      return response
        .status(400)
        .send({ message: "incorrect username or password" });
    }

    const matchPassword = await bcrypt.compare(password, loginUser.password);
    if (!matchPassword) {
      return response
        .status(400)
        .send({ message: "incorrect username or password" });
    }

    const jwtToken = jwt.sign({ id: loginUser._id, username }, JWT_SECRET, {
      expiresIn: "1h",
    });

    return response
      .status(200)
      .send({ message: "user is authenticated", token: jwtToken });
  } catch (error) {
    console.log(error);
    response.status(500).send(error);
  }
});

const express=require("express");

const router=express.Router();

const auth=require("../controllers/controller");

const authMiddleware=require("../middleware/middleware");

const {body}=require("express-validator");

router.post(
    "/register",
    [
        body("username").notEmpty(),
        body("email").isEmail(),
        body("password").isLength({min:6}),
        body("address").notEmpty()
    ],
    auth.register
);

router.post(
    "/login",
    [
        body("email").isEmail(),
        body("password").notEmpty()
    ],
    auth.login
);

router.get(
    "/users/:id",
    authMiddleware,
    auth.getUser
);

module.exports=router;
const db = require("../config/db");
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");
const { validationResult } = require("express-validator");

exports.register=(req,res)=>{

    const errors=validationResult(req);

    if(!errors.isEmpty()){
        return res.status(400).json(errors.array());
    }

    const {username,email,password,address}=req.body;

    db.query(
        "SELECT * FROM users WHERE email=?",
        [email],
        async(err,result)=>{

            if(result.length>0){
                return res.status(409).json({
                    message:"Email already exists"
                });
            }

            const hashed=await bcrypt.hash(password,10);

            db.query(
                "INSERT INTO users(username,email,password,address) VALUES(?,?,?,?)",
                [username,email,hashed,address],
                (err,data)=>{

                    if(err){
                        return res.status(500).json(err);
                    }

                    res.status(201).json({
                        message:"User Registered"
                    });

                }
            );

        }

    );

};

exports.login=(req,res)=>{

    const errors=validationResult(req);

    if(!errors.isEmpty()){
        return res.status(400).json(errors.array());
    }

    const {email,password}=req.body;

    db.query(
        "SELECT * FROM users WHERE email=?",
        [email],
        async(err,result)=>{

            if(result.length===0){
                return res.status(401).json({
                    message:"Invalid Credentials"
                });
            }

            const user=result[0];

            const match=await bcrypt.compare(password,user.password);

            if(!match){
                return res.status(401).json({
                    message:"Invalid Credentials"
                });
            }

            const token=jwt.sign(
                {id:user.id},
                process.env.JWT_SECRET,
                {expiresIn:"1h"}
            );

            res.json({
                token
            });

        }
    );

};

exports.getUser=(req,res)=>{

    db.query(
        "SELECT id,username,email,address,created_at FROM users WHERE id=?",
        [req.params.id],
        (err,result)=>{

            if(result.length===0){
                return res.status(404).json({
                    message:"User not found"
                });
            }

            res.json(result[0]);

        }

    );

};
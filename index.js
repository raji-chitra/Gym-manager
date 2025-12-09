const express = require('express');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcrypt');   // FIXED SPELLING
const mongoose = require('mongoose');
const cors = require('cors');

const app = express();   // FIXED: define app
app.use(express.json()); // FIXED: needed for JSON body
app.use(cors());

// FIXED MONGODB CONNECTION
mongoose.connect('mongodb+srv://rajalakshmim23it_db_user:fullstack@cluster0.mo6pmhv.mongodb.net/')


const UserSchema = new mongoose.Schema({
    username:{
        type:String,
        required:true,
        unique:true
    },
    password:{
        type:String,
        required:true
    }
});

const User = mongoose.model('User',UserSchema);

const foodSchema = new mongoose.Schema({
    name:{
        type:String,
        required:true
    },
    daysSinceIAte:{
        type:Number,
        required:true
    },
    user:{
        type:mongoose.Schema.Types.ObjectId,
        ref:'User',
    }
});

const Food = mongoose.model('Food', foodSchema);

const verifyToken = (req, res, next) => {
    let token = req.headers['authorization'];   // FIXED: changed const → let

    if (!token) {
        return res.status(401).json({ message: 'No token provided' });
    }

    token = token.replace('Bearer ', '');

    jwt.verify(token, 'jwt_secret', (err, decoded) => {
        if (err) {
            return res.status(401).json({ message: 'Invalid token' });
        }
        req.userId = decoded.userId;
        next();
    });
};

// REGISTER
app.post('/api/register', async (req, res) => {
    const { username, password } = req.body;
    const hashedPassword = await bcrypt.hash(password, 10);

    const user = new User({ username, password: hashedPassword });
    await user.save();

    res.status(201).send('User registered');
});

// LOGIN
app.post('/api/login', async (req, res) => {
    try {
        const { username, password } = req.body;

        const user = await User.findOne({ username });
        if (!user) {
            return res.status(400).json({ message:'Invalid credentials' });
        }

        const isMatch = await bcrypt.compare(password, user.password);
        if (!isMatch) {
            return res.status(400).json({ message:'Invalid credentials' });
        }

        const token = jwt.sign(
            { userId: user._id },
            'jwt_secret',
            { expiresIn: '1h' }
        );

        res.json({ token, userId:user._id });

    } catch(error) {
        res.status(500).json({ message:'Internal server error' });
    }
});

// ADD FOOD
app.post('/api/food', verifyToken, async (req, res) => {
    try {
        const { name, daysSinceIAte } = req.body;
        const food = new Food({ name, daysSinceIAte, user: req.userId });

        await food.save();
        res.status(201).send('Food item added');

    } catch (error) {
        res.status(500).send({ "Error adding food items": error });
    }
});

// GET FOOD
app.get('/api/food', verifyToken, async (req, res) => {
    try {
        const foodItems = await Food.find({ user: req.userId });
        res.json(foodItems);

    } catch (error) {
        res.status(500).send({ "Error fetching food items": error });
    }
});

// UPDATE FOOD
app.put('/api/food/:id', verifyToken, async (req, res) => {   // FIXED: update → put
    try {
        const { name, daysSinceIAte } = req.body;

        await Food.findOneAndUpdate(
            { _id: req.params.id, user: req.userId },
            { name, daysSinceIAte }
        );

        res.send('Food item updated');

    } catch (error) {
        res.status(500).send({ "Error updating food item": error });
    }
});

// DELETE FOOD
app.delete('/api/food/:id', verifyToken, async (req, res) => {
    try {
        await Food.findOneAndDelete({ _id: req.params.id, user: req.userId });
        res.send('Food item deleted');

    } catch (error) {
        res.status(500).send({ "Error deleting food item": error });
    }
});

// START SERVER
app.listen(3000, () => {
    console.log("Server running on port 3000");
});

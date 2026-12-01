import Joi from 'joi';
import bcrypt from 'bcryptjs';
import { Instructor } from '../models/Instructor.js';

// =============================================================================
//  INSTRUCTOR PORTAL CONTROLLER
// =============================================================================
//
// Two layers of defense against NoSQL injection:
//
// 1. express-mongo-sanitize (app-wide, in app.js) is a blunt filter. It deletes
//    any key that starts with `$` or contains `.` from req.body, req.query and
//    req.params, so operators like $ne / $gt / $regex / $where never reach a
//    query. It does not know what shape a request should have.
//
// 2. Joi (per route, here) is an allow-list. It says exactly which fields
//    are accepted and what type and size each must be. A value like `{}` (what
//    is left of {"$ne": null} after sanitizing) is not a string, so it is
//    rejected.
//
// On top of that, queries are built from validated strings only, passwords are
// bcrypt hashes compared in code (never inside the query), and responses use an
// explicit list of public fields.
// =============================================================================

// Fields any visitor may see.
const PUBLIC_FIELDS = 'name department role';

// What the signed-in instructor gets back about their own account. No
// password, apiKey or private contact details: none of these belong in a
// login response, and the session lives in localStorage on the client.
function sessionProfile(doc) {
  return {
    id: doc._id.toString(),
    name: doc.name,
    username: doc.username,
    department: doc.department,
    role: doc.role
  };
}

function escapeRegex(str) {
  return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

const loginSchema = Joi.object({
  username: Joi.string().trim().min(1).max(64).required(),
  password: Joi.string().min(1).max(128).required()
});

// Compared against when the username does not exist, so a missing user and a
// wrong password take about the same time (no username-enumeration oracle).
const DUMMY_HASH = bcrypt.hashSync('not-a-real-password', 10);

// POST /api/instructors/login
export async function loginInstructor(req, res, next) {
  try {
    const { value, error } = loginSchema.validate(req.body, { stripUnknown: true });
    if (error) return res.status(400).json({ message: 'username and password must be strings' });

    // Look up by username only (a validated string). The password is checked
    // with bcrypt in code, so it can never act as a query operator or an oracle.
    const instructor = await Instructor.findOne({ username: value.username }).select('+password');

    const ok = await bcrypt.compare(value.password, instructor ? instructor.password : DUMMY_HASH);
    if (!instructor || !ok) {
      return res.status(401).json({ message: 'Invalid credentials' });
    }
    return res.json({ instructor: sessionProfile(instructor) });
  } catch (err) {
    next(err);
  }
}

// GET /api/instructors
// Public directory: safe fields only.
export async function getDirectory(req, res, next) {
  try {
    const instructors = await Instructor.find()
      .select(PUBLIC_FIELDS)
      .sort({ name: 1 })
      .lean();
    res.json({ instructors });
  } catch (err) {
    next(err);
  }
}

const searchSchema = Joi.object({
  name: Joi.string().trim().max(60),
  department: Joi.string().trim().max(60),
  role: Joi.string().valid('instructor', 'superadmin')
});

// GET /api/instructors/search?name=&department=&role=
export async function searchInstructors(req, res, next) {
  try {
    // Only allow-listed keys, and only plain string values. Anything else
    // (nested objects, arrays, sanitized operator leftovers, unknown keys) is
    // ignored instead of being passed into the filter.
    const raw = {};
    for (const key of ['name', 'department', 'role']) {
      if (typeof req.query[key] === 'string') raw[key] = req.query[key];
    }

    const { value, error } = searchSchema.validate(raw);
    if (error) return res.status(400).json({ message: error.message });

    // The filter is built by the server from validated strings, not taken
    // from the request.
    const filter = {};
    if (value.name) filter.name = { $regex: escapeRegex(value.name), $options: 'i' };
    if (value.department) filter.department = { $regex: `^${escapeRegex(value.department)}$`, $options: 'i' };
    if (value.role) filter.role = value.role;

    const instructors = await Instructor.find(filter)
      .select(PUBLIC_FIELDS)
      .sort({ name: 1 })
      .limit(50)
      .lean();
    res.json({ count: instructors.length, instructors });
  } catch (err) {
    next(err);
  }
}

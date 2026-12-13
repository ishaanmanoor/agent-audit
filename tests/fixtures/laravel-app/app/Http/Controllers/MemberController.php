<?php

namespace App\Http\Controllers;

use App\Models\TeamMember;
use Illuminate\Http\Request;

class MemberController extends Controller
{
    public function store(Request $request)
    {
        $member = TeamMember::create($request->all());
        return response()->json($member, 201);
    }
}

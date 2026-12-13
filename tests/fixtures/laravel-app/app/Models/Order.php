<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;

class Order extends Model
{
    protected $fillable = ['total_cents'];

    public function refunds()
    {
        return $this->hasMany(Refund::class);
    }
}

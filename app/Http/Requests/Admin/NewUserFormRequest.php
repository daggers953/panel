<?php

namespace Pterodactyl\Http\Requests\Admin;

use Pterodactyl\Models\User;
use Illuminate\Support\Collection;
use Illuminate\Container\Container;
use Illuminate\Contracts\Hashing\Hasher;
use Pterodactyl\Exceptions\DisplayException;

class NewUserFormRequest extends AdminFormRequest
{
    /**
     * Rules to apply to requests for updating or creating a user
     * in the Admin CP.
     */
    public function rules(): array
    {
        $rules = Collection::make(
            User::getRules()
        )->only([
            'email',
            'username',
            'name_first',
            'name_last',
            'password',
            'language',
            'root_admin',
        ])->toArray();

        // Require current password when creating a new admin user
        if ($this->input('root_admin') == 1) {
            $rules['current_password'] = ['required', 'string'];
        }

        return $rules;
    }

    /**
     * Verify the current password when creating admin users.
     *
     * @throws \Pterodactyl\Exceptions\DisplayException
     */
    public function authorize(): bool
    {
        if (!parent::authorize()) {
            return false;
        }

        // Verify current password when creating a new admin user
        if ($this->input('root_admin') == 1) {
            $hasher = Container::getInstance()->make(Hasher::class);
            
            if (!$hasher->check($this->input('current_password', ''), $this->user()->password)) {
                throw new DisplayException('You must provide your current password to create a new administrator account.');
            }
        }

        return true;
    }
}

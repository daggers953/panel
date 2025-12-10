<?php

namespace Pterodactyl\Http\Requests\Admin;

use Pterodactyl\Models\User;
use Illuminate\Support\Collection;
use Illuminate\Container\Container;
use Illuminate\Contracts\Hashing\Hasher;
use Pterodactyl\Exceptions\DisplayException;

class UserFormRequest extends AdminFormRequest
{
    /**
     * Rules to apply to requests for updating or creating a user
     * in the Admin CP.
     */
    public function rules(): array
    {
        $rules = Collection::make(
            User::getRulesForUpdate($this->route()->parameter('user'))
        )->only([
            'email',
            'username',
            'name_first',
            'name_last',
            'password',
            'language',
            'root_admin',
        ])->toArray();

        // Require current password when changing another admin's password
        $targetUser = $this->route()->parameter('user');
        $isChangingPassword = !empty($this->input('password'));
        $isTargetAdmin = $targetUser && $targetUser->root_admin;
        $isBecomingAdmin = $this->input('root_admin') == 1;
        $isDifferentUser = $targetUser && $this->user()->id !== $targetUser->id;

        if ($isChangingPassword && $isTargetAdmin && $isDifferentUser) {
            $rules['current_password'] = ['required', 'string'];
        }

        if ($isChangingPassword && $isBecomingAdmin && $isDifferentUser) {
            $rules['current_password'] = ['required', 'string'];
        }

        return $rules;
    }

    /**
     * Verify the current password when changing admin passwords.
     *
     * @throws \Pterodactyl\Exceptions\DisplayException
     */
    public function authorize(): bool
    {
        if (!parent::authorize()) {
            return false;
        }

        $targetUser = $this->route()->parameter('user');
        $isChangingPassword = !empty($this->input('password'));
        $isTargetAdmin = $targetUser && $targetUser->root_admin;
        $isBecomingAdmin = $this->input('root_admin') == 1;
        $isDifferentUser = $targetUser && $this->user()->id !== $targetUser->id;

        // Verify current password when changing another admin's password
        if ($isChangingPassword && ($isTargetAdmin || $isBecomingAdmin) && $isDifferentUser) {
            $hasher = Container::getInstance()->make(Hasher::class);
            
            if (!$hasher->check($this->input('current_password', ''), $this->user()->password)) {
                throw new DisplayException('You must provide your current password to change another administrator\'s password.');
            }
        }

        return true;
    }
}

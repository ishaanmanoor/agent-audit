class ProfilesController < AuthenticatedController
  def update
    @profile = Current.account.profiles.find(params[:id])
    @profile.update(params.require(:profile).permit!)
    redirect_to @profile
  end

  def update_settings
    @profile = Current.account.profiles.find(params[:id])
    @profile.update(profile_params)
    redirect_to @profile
  end

  private

  def profile_params
    params.require(:profile).permit(:display_name, :time_zone)
  end
end

#include <windows.h>
#include <winrt/Windows.Foundation.h>
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Microsoft.UI.Xaml.h>
#include <winrt/Microsoft.UI.Xaml.Controls.h>
#include <winrt/Microsoft.UI.Xaml.Markup.h>
#include <winrt/Microsoft.UI.Xaml.XamlTypeInfo.h>
#include <microsoft.ui.xaml.window.h>
using namespace winrt;
using namespace Microsoft::UI::Xaml;
using namespace Microsoft::UI::Xaml::Controls;
using namespace Microsoft::UI::Xaml::Markup;
struct App : ApplicationT<App, IXamlMetadataProvider> {
    XamlTypeInfo::XamlControlsXamlMetaDataProvider metadata;
    IXamlType GetXamlType(Windows::UI::Xaml::Interop::TypeName const &name) {
        return metadata.GetXamlType(name);
    }
    IXamlType GetXamlType(hstring const &name) { return metadata.GetXamlType(name); }
    com_array<XmlnsDefinition> GetXmlnsDefinitions() { return metadata.GetXmlnsDefinitions(); }
    Window window{nullptr};
    void OnLaunched(LaunchActivatedEventArgs const &) {
        Resources().MergedDictionaries().Append(XamlControlsResources());
        window = Window();
        window.Title(L"RouteLoom");
        TextBlock title;
        title.Text(L"RouteLoom");
        window.Content(title);
        window.Activate();
        if (std::wstring_view(GetCommandLineW()).ends_with(L"--smoke-test"))
            window.Close();
    }
};
int WINAPI wWinMain(HINSTANCE, HINSTANCE, PWSTR, int) {
    init_apartment(apartment_type::single_threaded);
    Application::Start([](auto &&) { make<App>(); });
    return 0;
}
